"""The tools for the owner's by-hand run: the stub receiver, the systemd-run wrapper and the whole procedure."""

import argparse
import base64
import io
import json
import os
import signal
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

# Synthetic stand-ins for what a collector might write and an owner must never see printed.
MARKER = "marker-" + "private-" + "value-1234"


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


# --- the stub receiver ---------------------------------------------------------------------------------------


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

    def machine(self, d: Path) -> harness.Machine:
        (d / "m").mkdir()
        m = harness.Machine(d / "m")
        ts.load_machine(m, ts.fixture("full-names"))
        now(m)
        return m

    def test_a_good_snapshot_is_accepted_and_every_check_is_reported(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            proc = self.start(d, m)
            self.assertEqual(m.run(None), (0, []))
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual(verdict["status"], 204)
            self.assertTrue(all(verdict[k] for k in ("path", "keyId", "headers", "window", "signature", "complete")))
            self.assertEqual((verdict["schema"], verdict["leaks"], verdict["errorEntries"]), ([], [], 0))
            self.assertEqual(json.loads((d / "out" / "received-1.json").read_bytes())["host"], "machine-1")

    def test_a_replayed_timestamp_is_refused(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            proc = self.start(d, m)
            self.assertEqual(m.run(None)[0], 0)
            proc.stdout.readline()
            code, lines = m.run(None)  # the same second again
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(proc.stdout.readline())["status"], 409)
            self.assertEqual(len(lines), 1)

    def test_a_forbidden_literal_is_reported_as_a_leak_without_repeating_it(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            (d / "forbid.txt").write_text("session-2 a_b\n")
            proc = self.start(d, m, "--forbid", str(d / "forbid.txt"))
            code, _ = m.run(None)
            line = proc.stdout.readline()
            self.assertEqual((code, json.loads(line)["status"]), (1, 422))
            self.assertEqual(json.loads(line)["leaks"], ["forbidden-literal-1"])
            self.assertNotIn("session-2", line)

    def test_a_foreign_signature_is_refused(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            other, _ = support.make_key(d)
            (m.credentials / "signing-key").write_bytes(other.read_bytes())
            proc = self.start(d, m)
            self.assertEqual(m.run(None)[0], 1)
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual((verdict["status"], verdict["signature"]), (401, False))

    def test_a_partial_snapshot_is_refused_unless_allowed(self):
        for extra, status, complete in (((), 422, False), (("--allow-partial",), 204, False)):
            with self.subTest(extra), support.tmpdir() as d:
                d = Path(d)
                m = self.machine(d)
                m.fragment("tern-host-a.json", {"error": "unavailable"})
                proc = self.start(d, m, *extra)
                m.run(None)
                verdict = json.loads(proc.stdout.readline())
                self.assertEqual(
                    (verdict["status"], verdict["complete"], verdict["errorEntries"]), (status, complete, 1)
                )

    def test_user_units_that_could_not_be_read_do_not_make_a_complete_collection(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            body = json.loads((m.fragments / "tern-host-b.json").read_text())
            body["units"] = [
                {"id": u["id"], "scope": "user", "load": "unknown", "active": "unknown", "sub": "unknown",
                 "result": "unknown", "sinceS": None}
                for u in body["units"]
            ]  # fmt: skip
            m.fragment("tern-host-b.json", body)
            now(m)
            proc = self.start(d, m)
            self.assertEqual(
                m.run(None), (1, ["evt=fleet.collector.terminal stage=send reason=rejected section=sender"])
            )
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual((verdict["status"], verdict["complete"], verdict["userUnitsUnread"]), (422, False, 1))
            self.assertEqual(verdict["errorEntries"], 0)

    def test_the_verdict_has_codes_and_counts_never_values_a_snapshot_chose(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            body = json.loads((m.fragments / "tern-host-a.json").read_text())
            body[MARKER] = 1  # an unknown key: the sender refuses it, so go through the verdict function directly
            sys.path.insert(0, str(support.ROOT / "tools"))
            import stub_receiver

            verdict, refuse = stub_receiver.snapshot_verdict(json.dumps({MARKER: 1}).encode(), [], False)
            self.assertTrue(refuse)
            self.assertNotIn(MARKER, json.dumps(verdict))
            self.assertEqual(verdict["schema"], ["missing-key", "unknown-key"])

    def run_stub(self, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, STUB, *argv], capture_output=True, text=True)

    def good_args(self, out: Path) -> list[str]:
        return ["--public-key-base64", base64.b64encode(bytes(32)).decode(), "--key-id", "k",
                "--audience", "https://localhost:1/x", "--out", str(out)]  # fmt: skip

    def test_an_existing_output_directory_is_refused_before_anything_changes(self):
        with support.tmpdir() as d:
            d = Path(d)
            for name, content in (("empty", None), ("used", "x")):
                (d / name).mkdir(mode=0o755)
                if content:
                    (d / name / "f").write_text(content)
                before = (d / name).stat().st_mode & 0o777
                result = self.run_stub(*self.good_args(d / name))
                self.assertEqual(result.returncode, 2, name)
                self.assertEqual((d / name).stat().st_mode & 0o777, before, "the refused directory was changed")
                self.assertEqual(sorted(p.name for p in (d / name).iterdir()), ["f"] if content else [])

    def test_arguments_are_validated_before_the_output_directory_is_created(self):
        with support.tmpdir() as d:
            d = Path(d)
            bad = (
                ["--public-key-base64", "not base64!"],
                ["--public-key-base64", base64.b64encode(bytes(31)).decode()],
                ["--key-id", "UPPER"],
                ["--audience", "http://localhost:1/x"],
                ["--audience", "https://admin.example.test/x"],
                ["--port", "70000"],
                ["--forbid", str(d / "absent")],
            )
            for override in bad:
                with self.subTest(override=override):
                    args = self.good_args(d / "never")
                    for i in range(0, len(override), 2):
                        if override[i] in args:
                            args[args.index(override[i]) + 1] = override[i + 1]
                        else:
                            args += override
                    result = self.run_stub(*args)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse((d / "never").exists(), "a refused run created the output directory")
                    self.assertNotIn(override[1], result.stderr)  # a refusal never echoes the value

    def test_the_output_directory_is_created_private_and_holds_the_key_of_its_certificate(self):
        with support.tmpdir() as d:
            d = Path(d)
            proc = subprocess.Popen(
                [sys.executable, STUB, *self.good_args(d / "fresh"), "--once"], stdout=subprocess.PIPE, text=True
            )
            try:
                proc.stdout.readline()
                self.assertEqual(oct((d / "fresh").stat().st_mode & 0o777), "0o700")
                self.assertTrue((d / "fresh" / "tls-key.pem").is_file())
                self.assertEqual(list(d.glob("stub-key-*")), [])
            finally:
                proc.kill()
                proc.wait()
                proc.stdout.close()


# --- hand_run ------------------------------------------------------------------------------------------------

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

UNIT_WITH_OUTPUT = """[Service]
Type=oneshot
ExecStart=/store/python /store/main.py collect-tern {config}
StandardOutput=truncate:{path}
MemoryDenyWriteExecute=true
"""

HOST = {"version": "4.5.6", "sessionCount": 0, "panes": 0, "working": 0, "clients": []}


def user_row(load="loaded"):
    return {"id": "example-user-unit", "scope": "user", "load": load, "active": "active", "sub": "running",
            "result": "success", "sinceS": 5}  # fmt: skip


class HandRun(unittest.TestCase):
    def test_properties_become_arguments_and_a_dropped_one_is_left_out(self):
        props, exec_start = hand_run.service_properties(SAMPLE)
        self.assertEqual(exec_start, "/store/python /store/main.py collect-tern /store/c.json")
        self.assertNotIn("ExecStart", dict(props))
        full = hand_run.command("u", props, exec_start.split(), set())
        self.assertIn("MemoryDenyWriteExecute=true", full)
        self.assertIn('Environment="A=b"', full)
        self.assertEqual(full[-4:], ["/store/python", "/store/main.py", "collect-tern", "/store/c.json"])
        dropped = hand_run.command("u", props, exec_start.split(), {"MemoryDenyWriteExecute"})
        self.assertNotIn("MemoryDenyWriteExecute=true", dropped)
        self.assertIn("SystemCallFilter=@system-service", dropped)

    def test_the_matrix_prints_four_variants_and_runs_nothing_in_a_dry_run(self):
        with support.tmpdir() as d:
            Path(d, "u.service").write_text(SAMPLE)
            out = subprocess.run(
                [sys.executable, str(support.ROOT / "tools" / "hand_run.py"), "--units-dir", d, "--unit", "u",
                 "--matrix", "--dry-run"],
                capture_output=True, text=True, check=True,
            ).stdout  # fmt: skip
        rows = out.splitlines()[1:]
        self.assertEqual(len(rows), 4)
        self.assertIn("(nothing)", rows[0])
        self.assertIn("MemoryDenyWriteExecute, SystemCallFilter", rows[3])
        self.assertEqual(sum("MemoryDenyWriteExecute=true" in r for r in rows), 2)

    def sender_unit(self, d: Path, extra: str = "") -> Path:
        cfg = d / "c.json"
        cfg.write_text(json.dumps({"endpoint": "https://admin.example.test/x", "keyId": "real", "host": "machine-1"}))
        (d / "s.service").write_text(
            f"[Service]\nExecStart=/store/py /m send {cfg}\nLoadCredential=signing-key:/prod/keys/real\n{extra}"
        )
        return cfg

    def test_a_unit_with_a_credential_never_runs_without_a_throwaway_key(self):
        with support.tmpdir() as d:
            d = Path(d)
            self.sender_unit(d)
            calls = []
            runner = lambda argv, **kw: calls.append(argv) or subprocess.CompletedProcess(argv, 0, "", "")  # noqa: E731
            for kwargs in (
                {},
                {"endpoint": "https://localhost:9/x"},
                {"exec_argv": ["{python}", "-c", "pass"]},
                {"dry_run": True},
            ):
                with self.subTest(kwargs=kwargs), self.assertRaises(hand_run.ProductionCredential):
                    hand_run.run_unit(d, "s", runner=runner, work_parent=str(d), **kwargs)
            self.assertEqual(calls, [], "a unit was started with the production credential")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(support.ROOT / "tools" / "hand_run.py"),
                    "--units-dir",
                    str(d),
                    "--unit",
                    "s",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 2)

    def test_with_a_throwaway_key_the_production_source_appears_nowhere(self):
        with support.tmpdir() as d:
            d = Path(d)
            self.sender_unit(d, "InaccessiblePaths=-/prod/keys\n")
            seen = []
            hand_run.run_unit(d, "s", signing_key=str(d / "k.pem"), exec_argv=["{python}", "-c", "pass"],
                              runner=lambda argv, **kw: seen.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""),
                              work_parent=str(d))  # fmt: skip
            flat = " ".join(seen[0])
            self.assertNotIn("/prod/keys/real", flat)
            self.assertIn(f"LoadCredential=signing-key:{d / 'k.pem'}", seen[0])
            self.assertEqual(seen[0][-3:], ["/store/py", "-c", "pass"])
            self.assertIn("--pipe", seen[0])

    def judge(self, content, declares=False, name="tern-host-b.json"):
        with support.tmpdir() as d:
            d = Path(d)
            cfg = d / "c.json"
            cfg.write_text(json.dumps({"userUnits": ["example-user-unit.service"] if declares else []}))
            out = d / name
            (d / "u.service").write_text(UNIT_WITH_OUTPUT.format(config=cfg, path=out))

            def runner(argv, **kw):
                if content is not None:
                    out.write_text(content if isinstance(content, str) else json.dumps(content))
                return subprocess.CompletedProcess(argv, 0, "", "")

            return hand_run.run_unit(d, "u", runner=runner, work_parent=str(d))

    def test_a_valid_fragment_counts_and_an_error_marker_does_not(self):
        self.assertTrue(self.judge(HOST).ok)
        result = self.judge({"error": "unavailable"})
        self.assertEqual((result.exit_status, result.ok, result.judgement), (0, False, "fragment-error-marker"))

    def test_the_other_failures_are_fixed_codes(self):
        cases = (("", "fragment-empty"), (None, "no-fragment"), ("{ nope", "fragment-not-json"),
                 ({**HOST, "sessionCount": "x"}, "fragment-schema:wrong-type"))  # fmt: skip
        for content, code in cases:
            with self.subTest(code=code):
                self.assertEqual(self.judge(content).judgement, code)

    def test_nothing_a_collector_wrote_reaches_a_judgement(self):
        for content in ({"error": MARKER}, {MARKER: 1, **HOST}, MARKER, '{"' + MARKER + '": '):
            with self.subTest(content=str(content)[:12]):
                result = self.judge(content)
                self.assertNotIn(MARKER, result.judgement)
                self.assertNotIn(MARKER, repr(result))
                self.assertTrue(
                    result.judgement in hand_run.JUDGEMENTS or result.judgement.startswith("fragment-schema:")
                )

    def test_a_carrier_must_have_really_read_its_user_units(self):
        self.assertEqual(
            self.judge({**HOST, "units": [user_row("unknown")]}, declares=True).judgement, "user-units-unread"
        )
        self.assertEqual(self.judge(HOST, declares=True).judgement, "user-units-missing")
        self.assertEqual(self.judge({**HOST, "units": []}, declares=True).judgement, "user-units-missing")
        self.assertTrue(self.judge({**HOST, "units": [user_row()]}, declares=True).ok)
        # A unit systemd answered about, even `not-found`, is a read; and a host that is not the carrier is not asked.
        self.assertTrue(self.judge({**HOST, "units": [user_row("not-found")]}, declares=True).ok)
        self.assertTrue(self.judge(HOST, declares=False).ok)

    def test_known_files_are_removed_one_by_one_then_the_directory_and_nothing_else(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "mine").mkdir()
            (d / "mine" / "a").write_text("1")
            self.assertTrue(hand_run.remove_known(d / "mine", ["a", "absent"]))
            self.assertFalse((d / "mine").exists())
            (d / "shared").mkdir()
            (d / "shared" / "a").write_text("1")
            (d / "shared" / "foreign").write_text("2")
            (d / "shared" / "subdir").mkdir()
            (d / "shared" / "subdir" / "deep").write_text("3")
            self.assertFalse(hand_run.remove_known(d / "shared", ["a"]))
            self.assertEqual(sorted(p.name for p in (d / "shared").iterdir()), ["foreign", "subdir"])
            self.assertTrue((d / "shared" / "subdir" / "deep").exists(), "something was removed recursively")

    def test_the_handoff_directory_is_removed_after_a_run(self):
        with support.tmpdir() as d:
            d = Path(d)
            cfg = self.sender_unit(d)
            (d / "ca.pem").write_text("ca")
            seen = {}

            def runner(argv, **kw):
                config = next(a for a in argv if a.endswith("sender.json"))
                work = Path(config).parent
                seen["mode"] = oct(work.stat().st_mode & 0o777)
                seen["files"] = sorted(p.name for p in work.iterdir())
                seen["config"] = json.loads(Path(config).read_text())
                return subprocess.CompletedProcess(argv, 0, "", "")

            hand_run.run_unit(d, "s", endpoint="https://localhost:9/x", key_id="stub-id", signing_key=str(d / "k"),
                              ca=d / "ca.pem", runner=runner, work_parent=str(d))  # fmt: skip
            self.assertEqual((seen["mode"], seen["files"]), ("0o755", ["ca.pem", "sender.json"]))
            self.assertEqual(
                (seen["config"]["endpoint"], seen["config"]["keyId"]), ("https://localhost:9/x", "stub-id")
            )
            self.assertEqual(list(d.glob("fleet-status-hand-run-*")), [])
            self.assertEqual(json.loads(cfg.read_text())["keyId"], "real")


# --- the procedure -------------------------------------------------------------------------------------------


class Terminal:
    def __init__(self, tty: bool) -> None:
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


class Person(unittest.TestCase):
    def check(self, *, euid=0, stdin=True, stdout=True, environ=None, typed="machine-x", hostname="machine-x"):
        def ask(prompt):
            if typed is None:
                raise EOFError
            return typed

        owner_run.ensure_person(Terminal(stdin), Terminal(stdout), environ or {"TERM": "xterm"}, euid, hostname, ask)

    def refused(self, reason, **kw):
        with self.assertRaises(owner_run.Refused) as caught:
            self.check(**kw)
        self.assertEqual(str(caught.exception), reason)

    def test_only_a_person_at_a_terminal_on_the_machine_gets_through(self):
        self.check()
        self.check(typed="  machine-x \n")
        self.refused("not-root", euid=1000)
        self.refused("not-a-terminal", stdin=False)
        self.refused("not-a-terminal", stdout=False)
        self.refused("automation-environment", environ={"CI": "true"})
        self.refused("automation-environment", environ={"GITHUB_ACTIONS": "true"})
        self.refused("automation-environment", environ={"NONINTERACTIVE": "1"})
        self.refused("automation-environment", environ={"TERM": "dumb"})
        self.refused("confirmation-mismatch", typed="another-machine")
        self.refused("no-confirmation", typed=None)

    def test_a_run_that_is_not_started_by_a_person_creates_nothing(self):
        with support.tmpdir() as d:
            proc = subprocess.run([sys.executable, str(support.ROOT / "tools" / "owner_run.py"), "--units-dir", d, "--endpoint-host", "x.example.test"],
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL)  # fmt: skip
            self.assertEqual(proc.returncode, 2)
            self.assertRegex(proc.stderr, r"refused: (not-root|not-a-terminal)")
            self.assertEqual(os.listdir(d), [])


class Inventory(unittest.TestCase):
    OUT = {"peers": "wg-a\tKEY1\n", "endpoints": "wg-a\tKEYX\t203.0.113.9:51820\nwg-a\tKEY2\t(none)\n",
           "allowed-ips": "wg-a\tKEY1\t192.0.2.2/32 198.51.100.0/24\n"}  # fmt: skip

    def sh(self, fail=None, outputs=None):
        outputs = outputs or self.OUT

        def run(argv, **kw):
            what = argv[3]
            if what == fail:
                return subprocess.CompletedProcess(argv, 1, f"{MARKER}\n", "")
            return subprocess.CompletedProcess(argv, 0, outputs[what], "")

        return run

    def test_each_column_is_read_from_its_own_position(self):
        found = owner_run.forbidden_literals(self.sh(), "/nonexistent/home", "nobody")
        # KEYX is only in the endpoint line's public-key column: widening the endpoint slice would add it.
        self.assertEqual(
            found, sorted(["KEY1", "203.0.113.9", "192.0.2.2", "198.51.100.0", "nobody", "/nonexistent/home"])
        )

    def test_an_endpoint_with_brackets_is_listed_with_and_without_them(self):
        out = {**self.OUT, "endpoints": "wg-a\tKEY1\t[2001:db8::9]:51820\n"}
        found = owner_run.forbidden_literals(self.sh(outputs=out), "/h", "u")
        self.assertIn("[2001:db8::9]", found)
        self.assertIn("2001:db8::9", found)

    def test_a_part_that_cannot_be_collected_fails_closed_with_a_fixed_name(self):
        for what, name in (("peers", "wg-peers"), ("endpoints", "wg-endpoints"), ("allowed-ips", "wg-allowed-ips")):
            with self.subTest(what), self.assertRaises(owner_run.InventoryError) as caught:
                owner_run.forbidden_literals(self.sh(fail=what), "/h", "u")
            self.assertEqual(caught.exception.operation, name)
            self.assertNotIn(MARKER, str(caught.exception))

    def test_a_missing_tool_an_empty_inventory_and_a_missing_name_fail_closed(self):
        def missing(argv, **kw):
            raise FileNotFoundError

        with self.assertRaises(owner_run.InventoryError) as caught:
            owner_run.forbidden_literals(missing, "/h", "u")
        self.assertEqual(caught.exception.operation, "wg-peers")
        empty = {"peers": "", "endpoints": "", "allowed-ips": ""}
        for home, user, name in (("/h", "u", "inventory-empty"), ("/h", "", "account-name"), ("", "u", "home-path")):
            outputs = empty if name == "inventory-empty" else self.OUT
            with self.subTest(name), self.assertRaises(owner_run.InventoryError) as caught:
                owner_run.forbidden_literals(self.sh(outputs=outputs), home, user)
            self.assertEqual(caught.exception.operation, name)


class Probes(unittest.TestCase):
    """The programs that run inside the sender's sandbox are exercised for real, not assumed."""

    def run_probe(self, code, *args):
        return subprocess.run([sys.executable, "-c", code, *args]).returncode

    @unittest.skipIf(os.geteuid() == 0, "a root user can read an unreadable directory")
    def test_the_mask_probe_tells_masking_from_a_broken_control(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "open").mkdir()
            (d / "closed").mkdir()
            (d / "closed").chmod(0)
            try:
                self.assertEqual(self.run_probe(owner_run.MASK_PROBE, sys.executable, str(d / "closed")), 0)
                self.assertEqual(
                    self.run_probe(owner_run.MASK_PROBE, sys.executable, str(d / "closed"), str(d / "open")), 11
                )
                self.assertEqual(self.run_probe(owner_run.MASK_PROBE, str(d / "closed"), str(d / "closed")), 10)
                self.assertEqual(self.run_probe(owner_run.READABLE_PROBE, str(d / "open")), 0)
                self.assertEqual(self.run_probe(owner_run.READABLE_PROBE, str(d / "closed")), 1)
            finally:
                (d / "closed").chmod(0o700)

    def test_the_resolution_probe_really_resolves(self):
        def run(host):
            argv = [a.replace("{python}", sys.executable) for a in owner_run.resolve_argv(host)]
            return subprocess.run(argv, capture_output=True).returncode

        self.assertEqual(run("localhost"), 0)
        self.assertNotEqual(run("does-not-resolve" + "." + "invalid"), 0)  # a no-op probe would pass here

    def test_the_expected_masks(self):
        self.assertEqual(owner_run.expected_masks("/run/keys/signing"), ["-/run/keys", "-/run/secrets"])
        self.assertEqual(owner_run.expected_masks("/run/secrets/fleet/key"), ["-/run/secrets/fleet", "-/run/secrets"])
        self.assertEqual(owner_run.expected_masks("/srv/keys/a/key"), ["-/srv/keys/a", "-/srv/keys", "-/run/secrets"])

    def test_a_missing_key_is_one_complete_event_and_a_failing_exit(self):
        line = owner_run.MISSING_KEY_EVENT
        good = f"{line}\n"
        self.assertTrue(owner_run.missing_key_reported(good, 1))
        self.assertFalse(owner_run.missing_key_reported(good, 0))
        self.assertFalse(owner_run.missing_key_reported(good + good, 1))
        self.assertFalse(owner_run.missing_key_reported("", 1))
        self.assertFalse(owner_run.missing_key_reported(line.replace("key-missing", "key-invalid") + "\n", 1))
        self.assertFalse(owner_run.missing_key_reported(good + line.replace("sender", "wireguard") + "\n", 1))
        self.assertFalse(owner_run.missing_key_reported(line + " extra\n", 1))
        self.assertFalse(owner_run.missing_key_reported("unrelated text mentioning key-missing\n", 1))


class Fake(owner_run.System):
    """The machine as the procedure sees it: files in a real temporary directory, nothing else touched."""

    def __init__(self, group=False, group_removal=True, wg_fail=None, interrupt=False, foreign=False):
        self.group = group
        self.group_removal = group_removal
        self.wg_fail = wg_fail
        self.interrupt = interrupt
        self.foreign = foreign
        self.calls = []
        self.added = []
        self.group_deleted = False

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        if argv[:3] == ["wg", "show", "all"]:
            if argv[3] == self.wg_fail:
                return subprocess.CompletedProcess(argv, 1, f"{MARKER}\n", "")
            out = {
                "peers": "wg-a\tKEY1\n",
                "endpoints": "wg-a\tKEY1\t203.0.113.9:51820\n",
                "allowed-ips": "wg-a\tKEY1\t192.0.2.2/32\n",
            }
            return subprocess.CompletedProcess(argv, 0, out[argv[3]], "")
        if argv[:2] == ["openssl", "genpkey"]:
            Path(argv[argv.index("-out") + 1]).write_text("throwaway")
        if argv[:2] == ["openssl", "pkey"]:
            return subprocess.CompletedProcess(argv, 0, bytes(12) + bytes(range(32)), b"")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def group_exists(self, name):
        return self.group

    def add_group(self, name):
        self.group = True
        self.added.append(name)

    def del_group(self, name):
        self.group_deleted = self.group_removal
        return self.group_removal

    def make_dir(self, path, group):
        os.mkdir(path, 0o750)
        if self.interrupt:
            os.kill(os.getpid(), signal.SIGINT)  # lands in the interval the procedure must protect


class StubProcess:
    def __init__(self, out_dir_holder):
        self.stdout = io.StringIO(json.dumps({"listening": "x", "ca": "y"}) + "\n")
        self.terminated = False
        self.holder = out_dir_holder

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.terminated = True


class Procedure(unittest.TestCase):
    def setUp(self):
        self.tmp = support.tmpdir()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.frag = self.root / "fragments"
        self.keydir = self.root / "prod" / "area"
        self.keydir.mkdir(parents=True)
        self.key_source = self.keydir / "key"
        self.units = self.root / "units"
        self.units.mkdir()
        self.parent = self.root / "run"
        self.parent.mkdir()
        self.masks = owner_run.expected_masks(str(self.key_source))
        self.write_units()
        self.scenario = {
            "wireguard": {"interfaces": []},
            "tern-host-a": HOST,
            "tern-host-b": {**HOST, "units": [user_row()]},
        }
        self.exec_codes = {"mask": 0, "readable": 0, "masked-readable": 1, "resolve": 0}
        self.verdict = {"complete": True, "leaks": [], "schema": [], "errorEntries": 0, "userUnitsUnread": 0}
        self.calls = []
        self.stub_out = None
        self.stub = None
        self.sender_extra_file = None

    def write_units(self, masks=None):
        masks = self.masks if masks is None else masks
        cfg_b = self.root / "b.json"
        cfg_b.write_text(json.dumps({"userUnits": ["example-user-unit.service"]}))
        cfg_a = self.root / "a.json"
        cfg_a.write_text(json.dumps({"userUnits": []}))
        sender_cfg = self.root / "s.json"
        sender_cfg.write_text(json.dumps({"endpoint": "https://admin.example.test/x", "keyId": "real"}))
        for name, cfg, section in (
            ("fleet-status-wireguard", cfg_a, "wireguard"),
            ("fleet-status-tern-host-a", cfg_a, "tern-host-a"),
            ("fleet-status-tern-host-b", cfg_b, "tern-host-b"),
        ):
            (self.units / f"{name}.service").write_text(
                f"[Service]\nExecStart=/store/py /m collect {cfg}\nStandardOutput=truncate:{self.frag / (section + '.json')}\n"
                "MemoryDenyWriteExecute=true\nSystemCallFilter=@system-service\n"
            )
        lines = "".join(f"InaccessiblePaths={m}\n" for m in masks)
        (self.units / "fleet-status-send.service").write_text(
            f"[Service]\nExecStart=/store/py /m send {sender_cfg}\nLoadCredential=signing-key:{self.key_source}\n"
            f"SetCredential=signing-key:\n{lines}"
        )

    # --- fakes handed to the procedure -------------------------------------------------------------------
    def popen(self, argv, **kw):
        self.stub_out = Path(argv[argv.index("--out") + 1])
        self.stub_out.mkdir()
        (self.stub_out / "ca.pem").write_text("ca")
        (self.stub_out / "tls-key.pem").write_text("k")
        self.stub = StubProcess(self.stub_out)
        return self.stub

    def runner(self, argv, **kw):
        self.calls.append(list(argv))
        flat = "\n".join(argv)
        for a in argv:
            if a.startswith("StandardOutput=truncate:"):
                path = Path(a.split("truncate:")[1])
                content = self.scenario[path.stem]
                path.write_text(content if isinstance(content, str) else json.dumps(content))
                if self.sender_extra_file:
                    (self.frag / self.sender_extra_file).write_text("foreign")
                return subprocess.CompletedProcess(argv, 0, "", "")
        if owner_run.MASK_PROBE in flat:
            return subprocess.CompletedProcess(argv, self.exec_codes["mask"], "", "")
        if owner_run.READABLE_PROBE in flat:
            masked = any(a.startswith("InaccessiblePaths=") and "fleet-status-owner-control" in a for a in argv)
            return subprocess.CompletedProcess(
                argv, self.exec_codes["masked-readable"] if masked else self.exec_codes["readable"], "", ""
            )
        if owner_run.RESOLVE_PROBE in flat:
            return subprocess.CompletedProcess(argv, self.exec_codes["resolve"], "", "")
        if "--pipe" in argv:
            out = owner_run.MISSING_KEY_EVENT + "\n" if self.exec_codes.get("missing-reported", True) else ""
            return subprocess.CompletedProcess(argv, 1, out, "")
        (self.stub_out / "verdict-1.json").write_text(json.dumps(self.verdict))
        (self.stub_out / "received-1.json").write_text("{}")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def go(self, system=None, **kw):
        system = system or Fake()
        args = argparse.Namespace(
            units_dir=self.units, key_id="owner-run", endpoint_host="admin.example.test", work_parent=str(self.parent)
        )
        lines = []
        before = set(Path(tempfile.gettempdir()).glob("owner-run-*"))
        try:
            code = owner_run.execute(args, system=system, popen=self.popen, unit_runner=self.runner, say=lines.append,
                                     home="/nonexistent/home", user="nobody")  # fmt: skip
        finally:
            self.leftover_work = set(Path(tempfile.gettempdir()).glob("owner-run-*")) - before
        return code, lines, system

    # --- the scenarios ---------------------------------------------------------------------------------
    def test_a_clean_run_passes_and_leaves_nothing(self):
        code, lines, system = self.go()
        self.assertEqual((code, lines[-1]), (0, "PASSED"), lines)
        self.assertFalse(self.frag.exists())
        self.assertEqual(system.added, ["fleet-status"])
        self.assertTrue(system.group_deleted)
        self.assertTrue(self.stub.terminated)
        self.assertEqual(self.leftover_work, set())
        self.assertEqual(os.listdir(self.parent), [])
        self.assertTrue(self.keydir.exists())

    def test_the_production_credential_is_loaded_by_no_run_at_all(self):
        code, lines, _ = self.go()
        self.assertEqual(code, 0, lines)
        senders = [
            c for c in self.calls if any("by-hand" in a for a in c) and any(a.startswith("LoadCredential=") for a in c)
        ]
        self.assertEqual(len(senders), 6)  # the post, the missing key, the mask probe, two controls, the resolution
        for argv in senders:
            self.assertNotIn(str(self.key_source), "\n".join(argv))
            credential = next(a for a in argv if a.startswith("LoadCredential="))
            self.assertIn("throwaway.pem" if "absent" not in credential else "absent.pem", credential)

    def test_each_matrix_variant_is_run_for_each_tern_unit(self):
        self.go()
        for unit in ("fleet-status-tern-host-a", "fleet-status-tern-host-b"):
            runs = [c for c in self.calls if f"--unit={unit}-by-hand" in c]
            self.assertEqual(len(runs), 5, unit)  # four matrix variants and the plain collection
            self.assertEqual(sum("MemoryDenyWriteExecute=true" in c for c in runs), 3)
            self.assertEqual(sum("SystemCallFilter=@system-service" in c for c in runs), 3)

    def test_an_existing_fragment_directory_stops_the_run_before_anything_is_touched(self):
        self.frag.mkdir()
        system = Fake()
        code, lines, _ = self.go(system)
        self.assertEqual((code, lines), (2, ["refused: fragment-directory-exists"]))
        self.assertEqual((system.calls, system.added, self.calls), ([], [], []))

    def test_an_existing_group_is_neither_created_nor_removed(self):
        system = Fake(group=True)
        self.assertEqual(self.go(system)[0], 0)
        self.assertEqual(system.added, [])
        self.assertFalse(system.group_deleted)

    def test_a_group_that_cannot_be_removed_fails_the_run(self):
        code, lines, _ = self.go(Fake(group_removal=False))
        self.assertEqual(code, 1)
        self.assertTrue(lines[-1].startswith("FAILED"), lines[-1])

    def test_a_directory_with_a_file_nobody_here_created_is_left_alone_and_fails_the_run(self):
        self.sender_extra_file = "foreign.txt"
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertEqual(
            [p.name for p in self.frag.iterdir()],
            ["foreign.txt"],
            "the foreign file was removed or the directory dropped",
        )
        self.assertTrue(lines[-1].startswith("FAILED"))

    def test_a_run_interrupted_right_after_the_directory_is_made_still_removes_it_and_the_group(self):
        system = Fake(interrupt=True)
        with self.assertRaises(KeyboardInterrupt):
            self.go(system)
        self.assertFalse(self.frag.exists(), "the directory was left behind")
        self.assertTrue(system.group_deleted, "the group was left behind")
        self.assertEqual(self.leftover_work, set())

    def test_nothing_is_removed_recursively(self):
        code, _, system = self.go()
        self.assertEqual(code, 0)
        self.assertFalse(any(c[0] in ("rm", "rmdir") or "-rf" in c or "-r" in c[1:2] for c in system.calls))
        source = (support.ROOT / "tools" / "owner_run.py").read_text() + (
            support.ROOT / "tools" / "hand_run.py"
        ).read_text()
        self.assertNotIn("rmtree", source)
        self.assertNotIn("rm -rf", source)

    def test_an_inventory_that_cannot_be_collected_fails_closed_and_cleans_up(self):
        for what, name in (("peers", "wg-peers"), ("endpoints", "wg-endpoints"), ("allowed-ips", "wg-allowed-ips")):
            with self.subTest(what):
                self.calls.clear()
                self.frag_cleanup()
                code, lines, system = self.go(Fake(wg_fail=what))
                self.assertEqual(code, 1)
                self.assertIn(f"inventory: FAILED {name}", lines)
                self.assertNotIn(MARKER, "\n".join(lines))
                self.assertEqual(self.calls, [], "a unit ran with an incomplete leak inventory")
                self.assertFalse(self.frag.exists())
                self.assertTrue(system.group_deleted)

    def frag_cleanup(self):
        if self.frag.exists():
            self.frag.rmdir()

    def test_a_collector_that_only_wrote_an_error_marker_fails_the_run_without_printing_its_content(self):
        self.scenario["tern-host-a"] = {"error": MARKER}
        code, lines, system = self.go()
        self.assertEqual(code, 1)
        self.assertIn("fragment-error-marker", "\n".join(lines))
        self.assertNotIn(MARKER, "\n".join(lines))
        self.assertTrue(system.group_deleted)

    def test_a_schema_invalid_fragment_prints_a_rule_code_and_no_key_it_chose(self):
        self.scenario["tern-host-a"] = {MARKER: 1, **HOST}
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertIn("fragment-schema:unknown-key", "\n".join(lines))
        self.assertNotIn(MARKER, "\n".join(lines))

    def test_user_units_that_were_not_really_read_fail_the_run(self):
        self.scenario["tern-host-b"] = {**HOST, "units": [user_row("unknown")]}
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertIn("user-units-unread", "\n".join(lines))

    def test_a_stub_verdict_that_is_not_complete_clean_and_read_fails_the_run(self):
        for change in ({"complete": False}, {"leaks": ["x"]}, {"schema": ["bad"]}, {"userUnitsUnread": 1}):
            with self.subTest(change=change):
                self.frag_cleanup()
                self.verdict = {
                    "complete": True,
                    "leaks": [],
                    "schema": [],
                    "errorEntries": 0,
                    "userUnitsUnread": 0,
                    **change,
                }
                code, lines, _ = self.go()
                self.assertEqual(code, 1)
                self.assertTrue(any("stub verdict" in ln and "FAILED" in ln for ln in lines), lines)
                self.assertTrue(lines[-1].startswith("FAILED"))

    def test_a_missing_key_that_is_not_reported_once_fails_the_run(self):
        self.exec_codes["missing-reported"] = False
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("missing key" in ln and "FAILED" in ln for ln in lines), lines)

    def test_zero_masks_or_the_wrong_masks_fail_the_run(self):
        for masks, label in (
            ([], "none"),
            (["-/run/secrets"], "too few"),
            ([*owner_run.expected_masks("/x/y/k")], "another set"),
            ([*self.masks, "-/extra"], "too many"),
        ):
            with self.subTest(label):
                self.frag_cleanup()
                self.write_units(masks)
                code, lines, _ = self.go()
                self.assertEqual(code, 1)
                self.assertTrue(
                    any("masked paths are the expected set" in ln and "FAILED" in ln for ln in lines), lines
                )

    def test_a_key_directory_that_does_not_exist_cannot_be_probed(self):
        self.keydir.rmdir()
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("key's directory exists" in ln and "FAILED" in ln for ln in lines))

    def test_the_probes_name_what_failed(self):
        for key, code_name in (("mask", "masked-path-readable"),):
            self.frag_cleanup()
            self.exec_codes[key] = 11
            code, lines, _ = self.go()
            self.assertEqual(code, 1)
            self.assertIn(code_name, "\n".join(lines))
        self.frag_cleanup()
        self.exec_codes["mask"] = 10
        self.assertIn("probe-control-unreadable", "\n".join(self.go()[1]))

    def test_the_control_tells_masking_from_ordinary_denial(self):
        # An ordinary directory that cannot be read even without a mask: the control cannot show anything.
        self.exec_codes["readable"] = 1
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("readable without a mask" in ln and "FAILED" in ln for ln in lines))
        # A mask that does not hide the directory: the mechanism is not working.
        self.frag_cleanup()
        self.exec_codes["readable"] = 0
        self.exec_codes["masked-readable"] = 0
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("unreadable once masked" in ln and "mask-mechanism-ineffective" in ln for ln in lines))

    def test_a_failing_resolution_fails_the_run(self):
        self.exec_codes["resolve"] = 1
        code, lines, _ = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("resolves" in ln and "FAILED" in ln for ln in lines))
        self.assertIn(self.runner_resolve_host(), self.resolve_args())

    def resolve_args(self):
        return [c for c in self.calls if owner_run.RESOLVE_PROBE in "\n".join(c)][0]

    def runner_resolve_host(self):
        return "admin.example.test"

    def test_output_lines_are_fixed_phrases_and_numbers(self):
        self.scenario["tern-host-a"] = {"error": MARKER}
        _, lines, _ = self.go()
        for line in lines:
            self.assertNotIn(MARKER, line)
            self.assertNotIn(str(self.root), line)  # no machine path
            self.assertNotIn("KEY1", line)
            self.assertNotIn("203.0.113.9", line)

    def test_the_new_directory_is_acquired_exclusively(self):
        class Racy(Fake):
            def make_dir(self, path, group):
                os.mkdir(path)  # somebody else made it first
                super().make_dir(path, group)

        system = Racy()
        with self.assertRaises(FileExistsError):
            self.go(system)
        self.assertTrue(self.frag.exists(), "a directory the run did not create was removed")
        self.assertFalse(system.group_deleted is False and system.added == [])

    def test_the_real_system_makes_a_directory_exclusively(self):
        target = self.root / "exclusive"
        target.mkdir()
        with self.assertRaises(FileExistsError):
            owner_run.System().make_dir(str(target), "root")


if __name__ == "__main__":
    unittest.main()
