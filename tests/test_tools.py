"""The tools for the owner's by-hand run: the stub receiver, the unit translation and the whole procedure."""

import argparse
import base64
import contextlib
import http.client
import io
import json
import os
import pwd
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

import harness
import support
import test_sender as ts

TOOLS = support.ROOT / "tools"
STUB = str(TOOLS / "stub_receiver.py")
sys.path.insert(0, str(TOOLS))
import hand_run  # noqa: E402
import owner_run  # noqa: E402
import stub_receiver  # noqa: E402

# Synthetic stand-ins for what a collector might write and an owner must never see printed.
MARKER = "marker-" + "private-" + "value-1234"
KEY1 = base64.b64encode(bytes([1]) * 32).decode()
KEY2 = base64.b64encode(bytes(range(200, 232))).decode()
KEY_WITH_SLASH = (
    "/" + base64.b64encode(bytes(range(33)) * 2)[:41].decode() + "/="
)  # a slash first, one inside, 44 chars


def now(machine: harness.Machine) -> None:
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
    def start(self, d: Path, machine: harness.Machine, *extra: str, expect_host="machine-1"):
        port = free_port()
        machine.endpoint = f"https://localhost:{port}/api/fleet-status/ingest"
        self.port = port
        self.out = d / "out"
        proc = subprocess.Popen(
            [sys.executable, "-B", STUB, "--public-key-base64", raw_public_key(machine.private),
             f"--key-id={machine.key_id}", "--audience", machine.endpoint, "--expect-host", expect_host,
             "--out", str(self.out), "--port", str(port), *extra],
            stdout=subprocess.PIPE, text=True,
        )  # fmt: skip
        info = json.loads(proc.stdout.readline())
        self.ca = info["ca"]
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
            for key in ("path", "keyId", "headers", "window", "signature", "complete", "hostBound"):
                self.assertTrue(verdict[key], key)
            self.assertEqual((verdict["schema"], verdict["leaks"], verdict["errorEntries"]), ([], [], 0))
            self.assertEqual(json.loads((self.out / "received-1.json").read_bytes())["host"], "machine-1")

    def test_a_snapshot_for_another_host_is_not_accepted(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            proc = self.start(d, m, expect_host="machine-2")
            self.assertEqual(m.run(None)[0], 1)
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual((verdict["status"], verdict["hostBound"], verdict["complete"]), (422, False, False))

    def test_a_replayed_timestamp_is_refused(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            proc = self.start(d, m)
            self.assertEqual(m.run(None)[0], 0)
            proc.stdout.readline()
            code, lines = m.run(None)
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

    def test_a_foreign_signature_is_refused_and_its_body_is_not_kept(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            other, _ = support.make_key(d)
            (m.credentials / "signing-key").write_bytes(other.read_bytes())
            proc = self.start(d, m)
            self.assertEqual(m.run(None)[0], 1)
            verdict = json.loads(proc.stdout.readline())
            self.assertEqual((verdict["status"], verdict["signature"]), (401, False))
            self.assertEqual(
                sorted(p.name for p in self.out.glob("received-*")), [], "an unauthenticated body was kept"
            )
            self.assertTrue((self.out / "verdict-1.json").exists())

    def test_a_partial_snapshot_is_refused_unless_allowed(self):
        for extra, status in (((), 422), (("--allow-partial",), 204)):
            with self.subTest(extra), support.tmpdir() as d:
                d = Path(d)
                m = self.machine(d)
                m.fragment("tern-host-a.json", {"error": "unavailable"})
                proc = self.start(d, m, *extra)
                m.run(None)
                verdict = json.loads(proc.stdout.readline())
                self.assertEqual((verdict["status"], verdict["complete"], verdict["errorEntries"]), (status, False, 1))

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

    def test_the_verdict_has_codes_and_counts_never_values_a_snapshot_chose(self):
        verdict, refuse = stub_receiver.snapshot_verdict(json.dumps({MARKER: 1}).encode(), [], False)
        self.assertTrue(refuse)
        self.assertNotIn(MARKER, json.dumps(verdict))
        self.assertEqual(verdict["schema"], ["missing-key", "unknown-key"])

    # --- bounds ---------------------------------------------------------------------------------------------
    def raw_post(self, headers: list[tuple[str, str]], body: bytes = b"") -> int:
        context = ssl.create_default_context(cafile=self.ca)
        conn = http.client.HTTPSConnection("localhost", self.port, context=context, timeout=10)
        conn.putrequest("POST", "/api/fleet-status/ingest", skip_accept_encoding=True)
        for key, value in headers:
            conn.putheader(key, value)
        conn.endheaders(body or None)
        try:
            return conn.getresponse().status
        finally:
            conn.close()

    def test_the_length_is_judged_before_a_byte_of_the_body_is_read(self):
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            self.start(d, m)
            self.assertEqual(self.raw_post([]), 411)  # missing
            self.assertEqual(self.raw_post([("Content-Length", "abc")]), 400)  # malformed
            self.assertEqual(self.raw_post([("Content-Length", "-1")]), 400)
            self.assertEqual(self.raw_post([("Content-Length", "99999999999999999999")]), 400)
            self.assertEqual(self.raw_post([("Content-Length", "65537")]), 413)  # oversized, nothing was sent
            self.assertEqual(list(self.out.glob("received-*")), [])

    def test_a_slow_or_stopped_body_is_given_up_on(self):
        class Slow:
            def read(self, n):
                raise TimeoutError

        class Stops:
            def read(self, n):
                return b""

        class Endless:
            def read(self, n):
                return b"x" * n

        self.assertIsNone(stub_receiver.read_body(Slow(), 10, time.monotonic() + 5))
        self.assertIsNone(stub_receiver.read_body(Stops(), 10, time.monotonic() + 5))
        self.assertIsNone(stub_receiver.read_body(Endless(), 10**6, time.monotonic() - 1))  # the deadline has passed
        self.assertEqual(stub_receiver.read_body(Endless(), 20000, time.monotonic() + 5), b"x" * 20000)
        self.assertEqual(stub_receiver.content_length("0"), 0)
        self.assertEqual(stub_receiver.content_length("65536"), 65536)

    def test_the_stub_listens_on_the_numeric_loopback_address_only(self):
        import ipaddress

        self.assertTrue(ipaddress.ip_address(stub_receiver.LOOPBACK).is_loopback)
        self.assertEqual(stub_receiver.LOOPBACK.split(".")[0], "127")
        with support.tmpdir() as d:
            d = Path(d)
            m = self.machine(d)
            self.start(d, m)
            with socket.create_connection((stub_receiver.LOOPBACK, self.port), timeout=5):
                pass
        source = (TOOLS / "stub_receiver.py").read_text()
        self.assertNotIn('HTTPServer(("localhost"', source)

    def test_a_total_storage_budget_limits_what_is_kept(self):
        self.assertTrue(stub_receiver.keep_body(0, b"x" * 100))
        self.assertTrue(stub_receiver.keep_body(stub_receiver.STORAGE_BUDGET - 100, b"x" * 100))
        self.assertFalse(stub_receiver.keep_body(stub_receiver.STORAGE_BUDGET - 99, b"x" * 100))
        self.assertGreater(stub_receiver.MAX_REQUESTS, 1)

    def run_stub(self, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-B", STUB, *argv], capture_output=True, text=True)

    def good_args(self, out: Path, **override: str) -> list[str]:
        args = {"--public-key-base64": base64.b64encode(bytes(32)).decode(), "--key-id": "k", "--expect-host": "machine-1",
                "--audience": "https://localhost:8443/x", "--out": str(out)}  # fmt: skip
        args.update(override)
        return [x for pair in args.items() for x in pair]

    def test_the_whole_audience_is_validated_before_anything_is_created(self):
        with support.tmpdir() as d:
            d = Path(d)
            for audience in (
                "https://localhost:0/x", "https://localhost:70000/x", "https://localhost:notaport/x",
                "https://user@localhost:8443/x", "https://user:pw@localhost:8443/x", "https://localhost:8443/x?a=b",
                "https://localhost:8443/x#frag", "https://[localhost:8443/x", "https://localhost/x", "http://localhost:8443/x",
                "https://admin.example.test:8443/x", "https://localhost:8443",
            ):  # fmt: skip
                with self.subTest(audience=audience):
                    result = self.run_stub(*self.good_args(d / "never", **{"--audience": audience}))
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertFalse((d / "never").exists())
                    self.assertNotIn("Traceback", result.stderr)

    def test_other_arguments_are_validated_first_and_never_echoed(self):
        with support.tmpdir() as d:
            d = Path(d)
            for override in (
                {"--public-key-base64": "not base64!"}, {"--public-key-base64": base64.b64encode(bytes(31)).decode()},
                {"--key-id": "UPPER"}, {"--expect-host": "Bad_Host"}, {"--forbid": str(d / "absent")},
            ):  # fmt: skip
                with self.subTest(override=override):
                    result = self.run_stub(*self.good_args(d / "never", **override))
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse((d / "never").exists())
                    self.assertNotIn(next(iter(override.values())), result.stderr)

    def test_an_existing_output_directory_is_refused_unchanged(self):
        with support.tmpdir() as d:
            d = Path(d)
            for name, content in (("empty", None), ("used", "x")):
                (d / name).mkdir(mode=0o755)
                if content:
                    (d / name / "f").write_text(content)
                before = (d / name).stat().st_mode & 0o777
                result = self.run_stub(*self.good_args(d / name))
                self.assertEqual(result.returncode, 2, name)
                self.assertEqual((d / name).stat().st_mode & 0o777, before)
                self.assertEqual(sorted(p.name for p in (d / name).iterdir()), ["f"] if content else [])

    def test_the_directory_is_created_exclusively_at_the_creation_itself(self):
        # The preliminary check is made to say "free" while the directory exists: only an exclusive mkdir refuses.
        with support.tmpdir() as d:
            d = Path(d)
            (d / "raced").mkdir(mode=0o755)
            (d / "raced" / "f").write_text("x")
            original = os.path.lexists
            stub_receiver.os.path.lexists = lambda p: False if str(p) == str(d / "raced") else original(p)
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    code = stub_receiver.main(["stub", *self.good_args(d / "raced")])
            finally:
                stub_receiver.os.path.lexists = original
            self.assertEqual(code, 2)
            self.assertEqual((d / "raced").stat().st_mode & 0o777, 0o755)
            self.assertEqual([p.name for p in (d / "raced").iterdir()], ["f"])
        with self.assertRaises(FileExistsError):
            stub_receiver.create_output_directory(Path(tempfile.gettempdir()))

    def test_the_directory_is_private_from_creation_and_holds_the_tls_key(self):
        with support.tmpdir() as d:
            d = Path(d)
            port = free_port()
            args = self.good_args(d / "fresh", **{"--audience": f"https://localhost:{port}/x"})
            proc = subprocess.Popen(
                [sys.executable, "-B", STUB, *args, "--port", str(port), "--once"], stdout=subprocess.PIPE, text=True
            )
            try:
                proc.stdout.readline()
                self.assertEqual(oct((d / "fresh").stat().st_mode & 0o777), "0o700")
                self.assertTrue((d / "fresh" / "tls-key.pem").is_file())
            finally:
                proc.kill()
                proc.wait()
                proc.stdout.close()


# --- a synthetic store and the units the module generates ---------------------------------------------------

HARDENING = (
    "Type=oneshot\nNoNewPrivileges=true\nProtectSystem=strict\nPrivateTmp=true\nProtectKernelTunables=true\n"
    "ProtectControlGroups=true\nRestrictSUIDSGID=true\nRestrictNamespaces=true\nLockPersonality=true\n"
    "MemoryDenyWriteExecute=true\nSystemCallFilter=@system-service\nTimeoutStartSec=30\nCapabilityBoundingSet=\n"
)
HOST = {"version": "4.5.6", "sessionCount": 0, "panes": 0, "working": 0, "clients": []}


def user_row(load="loaded"):
    return {"id": "example-user-unit", "scope": "user", "load": load, "active": "active", "sub": "running",
            "result": "success", "sinceS": 5}  # fmt: skip


class Units:
    """A synthetic store and unit directory shaped like the module's output: links into an immutable store."""

    def __init__(
        self, root: Path, hosts=("host-a", "host-b"), carrier="host-b", masks=None, extra_sender="", extra=None
    ):
        self.root = root
        self.store = root / "store"
        self.units = root / "units"
        self.frag = root / "fragments"
        self.keydir = root / "prod" / "area"
        self.key_source = self.keydir / "key"
        for path in (self.store, self.units, self.keydir):
            path.mkdir(parents=True, exist_ok=True)
        self.hosts = hosts
        self.masks = owner_run.expected_masks(str(self.key_source)) if masks is None else masks
        self.py = self.write("py", "#!/bin/sh\n")
        self.main = self.write("main.py", "")
        names = {"fleet-status-wireguard": ("collect-wireguard", "wireguard", [])}
        for h in hosts:
            names[f"fleet-status-tern-{h}"] = (
                "collect-tern",
                f"tern-{h}",
                ["example-user-unit.service"] if h == carrier else [],
            )
        for name, (role, section, user_units) in names.items():
            cfg = self.write(f"{name}.json", json.dumps({"userUnits": user_units}))
            self.unit(name, f"{self.py} -B -s -E {self.main} {role} {cfg}",
                      f"StandardOutput=truncate:{self.frag / (section + '.json')}\n" + (extra or {}).get(name, ""))  # fmt: skip
        sender_cfg = self.write("s.json", json.dumps({
            "ternHosts": list(hosts), "fragmentDir": str(self.frag), "endpoint": "https://admin.example.test/x",
            "host": "machine-1", "keyId": "real", "userUnits": []}))  # fmt: skip
        masks_text = "".join(f"InaccessiblePaths={m}\n" for m in self.masks)
        self.unit("fleet-status-send", f"{self.py} -B -s -E {self.main} send {sender_cfg}",
                  f"LoadCredential=signing-key:{self.key_source}\nSetCredential=signing-key:\n{masks_text}{extra_sender}")  # fmt: skip

    def write(self, name: str, text: str) -> Path:
        path = self.store / name
        path.write_text(text)
        return path

    def unit(self, name: str, exec_start: str, extra: str) -> None:
        text = (f"[Unit]\nDescription=x\nAfter=a.service\n\n[Service]\n{HARDENING}X-RestartIfChanged=false\n"
                f"X-StopIfChanged=false\nExecStart={exec_start}\n{extra}")  # fmt: skip
        stored = self.write(f"{name}.service", text)
        link = self.units / f"{name}.service"
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(stored)

    def pinned(self):
        return hand_run.load_pinned(self.units, str(self.store))


# --- hand_run: translation and pinning ----------------------------------------------------------------------


class Translation(unittest.TestCase):
    def test_activation_metadata_is_skipped_and_nothing_else_unknown_is_forwarded(self):
        props, words = hand_run.parse_unit(
            "[Service]\nX-RestartIfChanged=false\nX-StopIfChanged=false\nType=oneshot\nExecStart=/a b\n"
        )
        self.assertEqual((props, words), ([("Type", "oneshot")], ["/a", "b"]))

    def test_an_unexpected_directive_refuses_by_name(self):
        for directive in ("ExecStartPre", "ExecStartPost", "ExecStop", "ExecCondition", "LoadCredentialEncrypted",
                          "ImportCredential", "SetCredentialEncrypted", "RootDirectory", "BindPaths", "User2"):  # fmt: skip
            with self.subTest(directive), self.assertRaises(hand_run.UnitRefused) as caught:
                hand_run.parse_unit(f"[Service]\nExecStart=/a\n{directive}=/x\n")
            self.assertEqual(caught.exception.code, f"directive:{directive}")

    def test_other_malformed_units_are_refused(self):
        for text, code in (
            ("[Service]\nExecStart=/a\nExecStart=/b\n", "exec-start-count"),
            ("[Service]\nType=oneshot\n", "exec-start-count"),
            ("[Service]\nExecStart=-/a\n", "exec-start-form"),
            ("[Service]\nExecStart=a\n", "exec-start-form"),
            ("[Service]\nExecStart=/a\nType=one\\\nshot\n", "continuation-line"),
            ("[Service]\nExecStart=/a\nnonsense\n", "malformed-line"),
            ("[Mystery]\nExecStart=/a\n", "section"),
        ):  # fmt: skip
            with self.subTest(code=code), self.assertRaises(hand_run.UnitRefused) as caught:
                hand_run.parse_unit(text)
            self.assertEqual(caught.exception.code, code)

    def test_a_refused_unit_set_refuses_before_any_command_is_built(self):
        with support.tmpdir() as d:
            u = Units(Path(d), extra={"fleet-status-wireguard": "ExecStartPre=/bin/true\n"})
            with self.assertRaises(hand_run.UnitRefused) as caught:
                u.pinned()
            self.assertEqual(caught.exception.code, "directive:ExecStartPre")

    def test_the_translated_command_line_passes_a_strict_manager(self):
        # The manager refuses an assignment it does not know: the translation must hand it documented ones only.
        documented = {"Type", "NoNewPrivileges", "ProtectSystem", "PrivateTmp", "ProtectKernelTunables", "ProtectControlGroups",
                      "RestrictSUIDSGID", "RestrictNamespaces", "LockPersonality", "MemoryDenyWriteExecute", "SystemCallFilter",
                      "TimeoutStartSec", "CapabilityBoundingSet", "StandardOutput", "InaccessiblePaths", "LoadCredential",
                      "SetCredential", "DynamicUser", "User", "AmbientCapabilities", "IPAddressDeny", "RestrictAddressFamilies",
                      "SupplementaryGroups", "ProtectHome", "LimitFSIZE", "Environment"}  # fmt: skip
        with support.tmpdir() as d:
            u = Units(Path(d))
            units = u.pinned()
            for name, unit in units.items():
                argv = hand_run.command("systemd-run", name, unit.props, unit.argv)
                props = [argv[i + 1].split("=", 1)[0] for i, a in enumerate(argv) if a == "-p"]
                self.assertTrue(props)
                self.assertEqual(sorted(set(props) - documented), [], name)
                self.assertFalse(any(p.startswith("X-") for p in props), name)


class Pinning(unittest.TestCase):
    def test_the_expected_set_is_derived_from_the_sender_configuration(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            pinned = u.pinned()
            self.assertEqual(
                sorted(pinned),
                ["fleet-status-send", "fleet-status-tern-host-a", "fleet-status-tern-host-b", "fleet-status-wireguard"],
            )
            self.assertEqual(pinned["fleet-status-tern-host-b"].output, str(u.frag / "tern-host-b.json"))
            self.assertEqual(pinned["fleet-status-send"].output, None)

    def test_an_extra_unit_even_a_link_is_refused_and_nothing_is_scheduled(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            (u.units / "fleet-status-tern-extra.service").symlink_to(u.store / "fleet-status-tern-host-a.service")
            with self.assertRaises(hand_run.UnitRefused) as caught:
                u.pinned()
            self.assertEqual(caught.exception.code, "unexpected-unit-set")

    def test_a_missing_unit_is_refused(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            (u.units / "fleet-status-tern-host-a.service").unlink()
            with self.assertRaises(hand_run.UnitRefused) as caught:
                u.pinned()
            self.assertEqual(caught.exception.code, "missing-unit")

    def test_a_unit_that_does_not_resolve_into_the_store_is_refused_a_store_link_is_followed(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            outside = Path(d) / "outside.service"
            outside.write_text((u.store / "fleet-status-tern-host-a.service").read_text())
            (u.units / "fleet-status-tern-host-a.service").unlink()
            (u.units / "fleet-status-tern-host-a.service").symlink_to(outside)
            with self.assertRaises(hand_run.UnitRefused) as caught:
                u.pinned()
            self.assertEqual(caught.exception.code, "not-in-store")
            # A store file reached through a chain of links is fine: it resolves to the store.
            (u.units / "fleet-status-tern-host-a.service").unlink()
            hop = Path(d) / "hop"
            hop.symlink_to(u.store / "fleet-status-tern-host-a.service")
            (u.units / "fleet-status-tern-host-a.service").symlink_to(hop)
            self.assertIn("fleet-status-tern-host-a", u.pinned())

    def test_a_program_or_configuration_outside_the_store_is_refused(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            text = (u.store / "fleet-status-wireguard.service").read_text().replace(str(u.py), "/usr/bin/other")
            (u.store / "fleet-status-wireguard.service").write_text(text)
            with self.assertRaises(hand_run.UnitRefused) as caught:
                u.pinned()
            self.assertEqual(caught.exception.code, "not-in-store")

    def test_the_fragment_destination_must_be_exactly_the_configured_one(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            text = (u.store / "fleet-status-tern-host-a.service").read_text().replace(str(u.frag), str(u.frag) + "/sub")
            (u.store / "fleet-status-tern-host-a.service").write_text(text)
            with self.assertRaises(hand_run.UnitRefused) as caught:
                u.pinned()
            self.assertEqual(caught.exception.code, "fragment-destination")

    def test_the_command_line_must_have_the_shape_the_module_generates(self):
        for old, new, code in (
            (" -B -s -E ", " -s -E ", "exec-start-shape"),
            (" collect-wireguard ", " send ", "exec-start-role"),
        ):
            with self.subTest(code), support.tmpdir() as d:
                u = Units(Path(d))
                path = u.store / "fleet-status-wireguard.service"
                path.write_text(path.read_text().replace(old, new))
                with self.assertRaises(hand_run.UnitRefused) as caught:
                    u.pinned()
                self.assertEqual(caught.exception.code, code)

    def test_a_credential_on_a_collector_whatever_its_spelling_is_refused(self):
        for line, code in (("LoadCredential=x:/etc/key", "credential-directive"), ("SetCredential=x:y", "credential-directive"),
                           ("ImportCredential=x", "directive:ImportCredential"),
                           ("LoadCredentialEncrypted=x:/y", "directive:LoadCredentialEncrypted")):  # fmt: skip
            with self.subTest(line), support.tmpdir() as d:
                u = Units(Path(d), extra={"fleet-status-wireguard": line + "\n"})
                with self.assertRaises(hand_run.UnitRefused) as caught:
                    u.pinned()
                self.assertEqual(caught.exception.code, code)

    def test_what_was_read_is_what_runs(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            units = u.pinned()
            # The files change after they were read; the run uses what was read.
            (u.store / "s.json").write_text(
                json.dumps({"ternHosts": ["changed"], "endpoint": "https://changed.example.test/x"})
            )
            seen = {}

            def runner(argv, **kw):
                config = next(a for a in argv if a.endswith("sender.json"))
                seen["config"] = json.loads(Path(config).read_text())
                return subprocess.CompletedProcess(argv, 0, "", "")

            hand_run.run_unit(units, "fleet-status-send", endpoint="https://localhost:9/x", key_id="k",
                              signing_key=str(Path(d) / "k"), runner=runner, handoff_parent=str(d))  # fmt: skip
            self.assertEqual(seen["config"]["ternHosts"], ["host-a", "host-b"])
            self.assertEqual(seen["config"]["endpoint"], "https://localhost:9/x")

    def test_each_file_is_read_once(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            reads = []
            original = hand_run.read_once
            hand_run.read_once = lambda path, store: reads.append(os.path.realpath(path)) or original(path, store)
            try:
                u.pinned()
            finally:
                hand_run.read_once = original
            self.assertEqual(len(reads), len(set(reads)), "a file was read twice")

    def test_zero_tern_hosts_is_a_valid_set(self):
        with support.tmpdir() as d:
            u = Units(Path(d), hosts=(), carrier=None)
            self.assertEqual(sorted(u.pinned()), ["fleet-status-send", "fleet-status-wireguard"])


# --- hand_run: running and judging --------------------------------------------------------------------------


class Running(unittest.TestCase):
    def sender(self, d):
        u = Units(Path(d))
        return u, u.pinned()

    def test_a_unit_with_a_credential_never_runs_without_a_throwaway_key(self):
        with support.tmpdir() as d:
            _, units = self.sender(d)
            calls = []
            runner = lambda argv, **kw: calls.append(argv) or subprocess.CompletedProcess(argv, 0, "", "")  # noqa: E731
            for kwargs in (
                {},
                {"endpoint": "https://localhost:9/x"},
                {"exec_argv": ["{python}", "-c", "pass"]},
                {"dry_run": True},
            ):
                with self.subTest(kwargs=kwargs), self.assertRaises(hand_run.ProductionCredential):
                    hand_run.run_unit(units, "fleet-status-send", runner=runner, handoff_parent=str(d), **kwargs)
            self.assertEqual(calls, [])

    def test_with_a_throwaway_key_the_production_source_appears_nowhere(self):
        with support.tmpdir() as d:
            u, units = self.sender(d)
            seen = []
            hand_run.run_unit(units, "fleet-status-send", signing_key=str(Path(d) / "k.pem"), exec_argv=["{python}", "-B", "-c", "pass"],
                              runner=lambda argv, **kw: seen.append((argv, kw)) or subprocess.CompletedProcess(argv, 0, "", ""),
                              handoff_parent=str(d))  # fmt: skip
            argv, kw = seen[0]
            self.assertNotIn(str(u.key_source), " ".join(argv))
            self.assertIn(f"LoadCredential=signing-key:{Path(d) / 'k.pem'}", argv)
            self.assertEqual(argv[-4:], [str(u.py), "-B", "-c", "pass"])
            self.assertIn("--pipe", argv)
            self.assertTrue(kw["capture_output"])  # both streams are captured, never inherited
            self.assertIn("timeout", kw)

    def test_a_child_that_never_returns_is_a_timeout_and_its_output_is_never_printed(self):
        with support.tmpdir() as d:
            _, units = self.sender(d)

            def runner(argv, **kw):
                raise subprocess.TimeoutExpired(argv, kw["timeout"])

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                result = hand_run.run_unit(
                    units, "fleet-status-tern-host-a", runner=runner, handoff_parent=str(d), timeout=0.1
                )
            self.assertEqual((result.ok, result.judgement), (False, "timeout"))
            self.assertEqual(out.getvalue() + err.getvalue(), "")

    def test_a_childs_diagnostics_are_captured_not_inherited(self):
        with support.tmpdir() as d:
            _, units = self.sender(d)
            script = Path(d) / "noisy"
            script.write_text(
                f"#!{sys.executable}\nimport sys\nsys.stderr.write({MARKER!r})\nsys.stdout.write({MARKER!r})\n"
            )
            script.chmod(0o755)
            out, err = io.StringIO(), io.StringIO()
            real = subprocess.run
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                hand_run.run_unit(units, "fleet-status-tern-host-a", handoff_parent=str(d),
                                  systemd_run=str(script), runner=real)  # fmt: skip
            self.assertNotIn(MARKER, out.getvalue() + err.getvalue())

    def judge(self, units_obj, content, name="fleet-status-tern-host-b"):
        units = units_obj.pinned()
        out = units[name].output

        def runner(argv, **kw):
            if content is not None:
                Path(out).write_text(content if isinstance(content, str) else json.dumps(content))
            return subprocess.CompletedProcess(argv, 0, "", "")

        return hand_run.run_unit(units, name, runner=runner, handoff_parent=str(units_obj.root))

    def test_a_valid_fragment_counts_and_an_error_marker_does_not(self):
        with support.tmpdir() as d:
            u = Units(Path(d), carrier=None)
            u.frag.mkdir()
            self.assertTrue(self.judge(u, HOST).ok)
            result = self.judge(u, {"error": "unavailable"})
            self.assertEqual((result.exit_status, result.ok, result.judgement), (0, False, "fragment-error-marker"))

    def test_the_other_failures_are_fixed_codes(self):
        with support.tmpdir() as d:
            u = Units(Path(d), carrier=None)
            u.frag.mkdir()
            cases = (("", "fragment-empty"), (None, "no-fragment"), ("{ nope", "fragment-not-json"),
                     ({**HOST, "sessionCount": "x"}, "fragment-schema:wrong-type"))  # fmt: skip
            for content, code in cases:
                with self.subTest(code=code):
                    if content is None and (u.frag / "tern-host-b.json").exists():
                        (u.frag / "tern-host-b.json").unlink()
                    self.assertEqual(self.judge(u, content).judgement, code)

    def test_nothing_a_collector_wrote_reaches_a_judgement(self):
        with support.tmpdir() as d:
            u = Units(Path(d), carrier=None)
            u.frag.mkdir()
            for content in ({"error": MARKER}, {MARKER: 1, **HOST}, MARKER, '{"' + MARKER + '": '):
                with self.subTest(content=str(content)[:12]):
                    result = self.judge(u, content)
                    self.assertNotIn(MARKER, repr(result))
                    self.assertTrue(
                        result.judgement in hand_run.JUDGEMENTS or result.judgement.startswith("fragment-schema:")
                    )

    def test_a_carrier_must_have_really_read_its_user_units(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            u.frag.mkdir()
            self.assertEqual(self.judge(u, {**HOST, "units": [user_row("unknown")]}).judgement, "user-units-unread")
            self.assertEqual(self.judge(u, HOST).judgement, "user-units-missing")
            self.assertEqual(self.judge(u, {**HOST, "units": []}).judgement, "user-units-missing")
            self.assertTrue(self.judge(u, {**HOST, "units": [user_row()]}).ok)
            self.assertTrue(self.judge(u, {**HOST, "units": [user_row("not-found")]}).ok)
            self.assertTrue(self.judge(u, HOST, "fleet-status-tern-host-a").ok)  # not the carrier: not asked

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
            self.assertTrue((d / "shared" / "subdir" / "deep").exists())

    def test_a_handoff_directory_that_cannot_be_removed_fails_the_run_and_keeps_the_foreign_file(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            units = u.pinned()
            (Path(d) / "ca.pem").write_text("ca")
            kept = {}

            def runner(argv, **kw):
                work = Path(next(a for a in argv if a.endswith("sender.json"))).parent
                (work / "foreign.txt").write_text("not ours")
                kept["dir"] = work
                return subprocess.CompletedProcess(argv, 0, "", "")

            result = hand_run.run_unit(units, "fleet-status-send", endpoint="https://localhost:9/x", key_id="k",
                                       signing_key=str(Path(d) / "k"), ca=Path(d) / "ca.pem", runner=runner,
                                       handoff_parent=str(d))  # fmt: skip
            self.assertFalse(result.ok)
            self.assertEqual(result.left_behind, "left-behind:handoff-directory")
            self.assertEqual([p.name for p in kept["dir"].iterdir()], ["foreign.txt"])

    def test_the_handoff_directory_is_private_until_it_is_filled_and_gone_afterwards(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            units = u.pinned()
            (Path(d) / "ca.pem").write_text("ca")
            seen = {}

            def runner(argv, **kw):
                work = Path(next(a for a in argv if a.endswith("sender.json"))).parent
                seen["mode"] = oct(work.stat().st_mode & 0o777)
                seen["files"] = sorted(p.name for p in work.iterdir())
                return subprocess.CompletedProcess(argv, 0, "", "")

            hand_run.run_unit(units, "fleet-status-send", endpoint="https://localhost:9/x", key_id="k", signing_key=str(Path(d) / "k"),
                              ca=Path(d) / "ca.pem", runner=runner, handoff_parent=str(d))  # fmt: skip
            self.assertEqual((seen["mode"], seen["files"]), ("0o755", ["ca.pem", "sender.json"]))
            self.assertEqual(list(Path(d).glob("fleet-status-hand-run-*")), [])
            # A failure while making it world-traversable still removes it.
            original = os.chmod

            def failing(path, mode, *a, **k):
                if mode == 0o755:
                    raise PermissionError
                return original(path, mode, *a, **k)

            hand_run.os.chmod = failing
            try:
                with self.assertRaises(PermissionError):
                    hand_run.run_unit(units, "fleet-status-send", endpoint="https://localhost:9/x", key_id="k",
                                      signing_key=str(Path(d) / "k"), runner=runner, handoff_parent=str(d))  # fmt: skip
            finally:
                hand_run.os.chmod = original
            self.assertEqual(list(Path(d).glob("fleet-status-hand-run-*")), [])

    def test_the_command_line_has_the_systemd_run_path_it_was_given(self):
        with support.tmpdir() as d:
            u = Units(Path(d))
            seen = []
            hand_run.run_unit(u.pinned(), "fleet-status-wireguard", systemd_run="/abs/systemd-run", handoff_parent=str(d),
                              runner=lambda argv, **kw: seen.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))  # fmt: skip
            self.assertEqual(seen[0][0], "/abs/systemd-run")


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

    def test_a_refused_run_says_how_it_ended_and_that_nothing_is_left(self):
        with support.tmpdir() as d:
            proc = subprocess.run([sys.executable, "-B", str(TOOLS / "owner_run.py"), "--units-dir", d],
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL)  # fmt: skip
            self.assertEqual(proc.returncode, 2)
            self.assertIn("RESULT: REFUSED", proc.stdout)
            self.assertIn("LEFT BEHIND: none", proc.stdout)
            self.assertEqual(os.listdir(d), [])

    def test_the_summary_lines_exist_for_every_way_a_run_can_end(self):
        for code, word in (
            (0, "PASSED"),
            (1, "FAILED"),
            (2, "REFUSED"),
            (3, "FAILED (cleanup incomplete)"),
            (130, "INTERRUPTED"),
        ):
            lines = []
            self.assertEqual(owner_run.summarise(code, ["left-behind:group"] if code == 3 else [], lines.append), code)
            self.assertEqual(lines[0], f"RESULT: {word}")
            self.assertEqual(lines[1], "LEFT BEHIND: left-behind:group" if code == 3 else "LEFT BEHIND: none")

    def test_the_invoking_account_and_its_home_come_from_one_record(self):
        me = pwd.getpwuid(os.getuid())
        self.assertEqual(owner_run.invoking_account({"SUDO_USER": me.pw_name}), (me.pw_name, me.pw_dir))
        self.assertEqual(owner_run.invoking_account({}, os.getuid()), (me.pw_name, me.pw_dir))
        with self.assertRaises(owner_run.Refused):
            owner_run.invoking_account({"SUDO_USER": "no-such-account-here"})


class Tools(unittest.TestCase):
    def test_tools_are_found_once_by_absolute_path_in_trusted_locations_never_through_path(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "trusted").mkdir()
            (d / "elsewhere").mkdir()
            for name in ("a", "b"):
                (d / "trusted" / name).write_text("#!/bin/sh\n")
                (d / "trusted" / name).chmod(0o755)
            (d / "elsewhere" / "c").write_text("#!/bin/sh\n")
            (d / "elsewhere" / "c").chmod(0o755)
            found = owner_run.resolve_tools((str(d / "trusted"),), ("a", "b"))
            self.assertEqual(found, {"a": str(d / "trusted" / "a"), "b": str(d / "trusted" / "b")})
            old = os.environ["PATH"]
            os.environ["PATH"] = str(d / "elsewhere")
            try:
                with self.assertRaises(owner_run.Refused) as caught:
                    owner_run.resolve_tools((str(d / "trusted"),), ("a", "c"))
            finally:
                os.environ["PATH"] = old
            self.assertEqual(str(caught.exception), "tool-missing:c")

    def test_a_run_deadline_applies_to_every_tool_and_both_streams_are_captured(self):
        done = hand_run.run_bounded(["sleep", "5"], 0.2)
        self.assertEqual((done.returncode, done.timed_out), (124, True))
        noisy = hand_run.run_bounded(
            [sys.executable, "-c", "import sys; sys.stdout.write('o'); sys.stderr.write('e')"], 5
        )
        self.assertEqual((noisy.stdout, noisy.stderr), ("o", "e"))
        self.assertEqual(hand_run.run_bounded(["/nonexistent/tool"], 5).returncode, 127)

    def test_importing_the_tools_creates_nothing(self):
        with support.tmpdir() as d:
            d = Path(d)
            (d / "tools").mkdir()
            for name in ("owner_run.py", "hand_run.py", "stub_receiver.py", "scan.py"):
                (d / "tools" / name).write_bytes((TOOLS / name).read_bytes())
            (d / "src").mkdir()
            for path in (support.ROOT / "src" / "fleet_reporter").glob("*.py"):
                (d / "src" / "fleet_reporter").mkdir(exist_ok=True)
                (d / "src" / "fleet_reporter" / path.name).write_bytes(path.read_bytes())
            before = sorted(str(p) for p in d.rglob("*"))
            env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}
            for name in ("owner_run.py", "hand_run.py", "stub_receiver.py"):
                # Ordinary Python defaults, no -B: running a tool, with everything it imports, writes no bytecode.
                subprocess.run(
                    [sys.executable, str(d / "tools" / name), "--help"], check=True, env=env, capture_output=True
                )
            self.assertEqual(sorted(str(p) for p in d.rglob("*")), before)
            self.assertEqual(list(d.rglob("__pycache__")), [])


class Inventory(unittest.TestCase):
    GOOD = {"peers": f"wg-a\t{KEY1}\nwg-a\t{KEY2}\n",
            "endpoints": f"wg-a\t{KEY1}\t203.0.113.9:51820\nwg-a\t{KEY2}\t(none)\nwg-b\t{KEY1}\t[2001:db8::9]:51820\n",
            "allowed-ips": f"wg-a\t{KEY1}\t192.0.2.2/32 198.51.100.0/24\nwg-a\t{KEY2}\t(none)\nwg-b\t{KEY1}\t2001:db8::/64\n"}  # fmt: skip

    class Sys:
        def __init__(self, outputs, fail=None, timeout=None):
            self.outputs, self.fail, self.timeout = outputs, fail, timeout

        def tool(self, name):
            return name

        def run(self, argv, timeout=30):
            what = argv[3]
            if what == self.timeout:
                return hand_run.Bounded(124, "", "", timed_out=True)
            if what == self.fail:
                return hand_run.Bounded(1, f"{MARKER}\n", "")
            return hand_run.Bounded(0, self.outputs[what], "")

    def found(self, outputs=None, **kw):
        return owner_run.forbidden_literals(self.Sys(outputs or self.GOOD, **kw), "/nonexistent/home", "nobody")

    def test_each_column_has_its_own_grammar(self):
        self.assertEqual(
            self.found(),
            sorted(
                [
                    KEY1,
                    KEY2,
                    "203.0.113.9",
                    "2001:db8::9",
                    "[2001:db8::9]",
                    "192.0.2.2",
                    "198.51.100.0",
                    "2001:db8::",
                    "nobody",
                    "/nonexistent/home",
                ]
            ),
        )

    def test_keys_are_kept_whole_even_with_slashes_and_prefixes_are_cut_only_from_addresses(self):
        key = KEY_WITH_SLASH
        self.assertTrue(owner_run.KEY_RE.fullmatch(key), key)
        found = self.found({**self.GOOD, "peers": f"wg-a\t{key}\n"})
        self.assertIn(key, found)
        self.assertNotIn("/", "".join(x for x in found if x not in (key, "/nonexistent/home")))
        # A key that merely starts with a slash is not reduced to the empty string, nor split in two.
        self.assertFalse(any(len(x) < 5 and x != "" for x in found if x not in ("nobody",)))

    def test_a_truncated_or_malformed_row_is_an_error_not_a_smaller_inventory(self):
        for what, bad in (
            ("peers", "wg-a\n"), ("peers", f"wg-a\t{KEY1}\textra\n"), ("peers", "wg-a\tshort\n"),
            ("endpoints", f"wg-a\t{KEY1}\n"), ("endpoints", f"wg-a\t{KEY1}\tno-port\n"), ("endpoints", f"wg-a\t{KEY1}\t:51820\n"),
            ("allowed-ips", f"wg-a\t{KEY1}\n"), ("allowed-ips", f"wg-a\t{KEY1}\tnot-an-address/32\n"),
            ("allowed-ips", f"wg-a\t{KEY1}\t192.0.2.2/xx\n"), ("peers", f"bad name\t{KEY1}\n"),
        ):  # fmt: skip
            with self.subTest(what=what, bad=bad[:12]), self.assertRaises(owner_run.InventoryError) as caught:
                self.found({**self.GOOD, what: bad})
            self.assertEqual(
                caught.exception.operation,
                {"peers": "wg-peers", "endpoints": "wg-endpoints", "allowed-ips": "wg-allowed-ips"}[what],
            )

    def test_a_command_that_fails_or_hangs_fails_closed_with_a_fixed_name(self):
        for what, name in (("peers", "wg-peers"), ("endpoints", "wg-endpoints"), ("allowed-ips", "wg-allowed-ips")):
            for kw in ({"fail": what}, {"timeout": what}):
                with self.subTest(what=what, kw=kw), self.assertRaises(owner_run.InventoryError) as caught:
                    self.found(**kw)
                self.assertEqual(caught.exception.operation, name)
                self.assertNotIn(MARKER, str(caught.exception))

    def test_an_empty_inventory_and_a_missing_name_fail_closed(self):
        empty = {"peers": "", "endpoints": "", "allowed-ips": ""}
        for home, user, outputs, name in (
            ("/h", "u", empty, "inventory-empty"),
            ("/h", "", self.GOOD, "account-name"),
            ("", "u", self.GOOD, "home-path"),
        ):
            with self.subTest(name), self.assertRaises(owner_run.InventoryError) as caught:
                owner_run.forbidden_literals(self.Sys(outputs), home, user)
            self.assertEqual(caught.exception.operation, name)


class Probes(unittest.TestCase):
    """The programs that run inside the sender's sandbox are exercised for real, not assumed."""

    def run_probe(self, code, *args):
        return subprocess.run([sys.executable, "-B", "-c", code, *args]).returncode

    @unittest.skipIf(os.geteuid() == 0, "a root user can read an unreadable directory")
    def test_the_mask_probe_tests_reading_and_searching_separately(self):
        with support.tmpdir() as d:
            d = Path(d)
            modes = {"none": 0o000, "search-only": 0o100, "read-only": 0o400, "both": 0o500}
            for name in modes:
                (d / name).mkdir()
            for name, mode in modes.items():
                (d / name).chmod(mode)
            try:
                run = lambda *paths: self.run_probe(owner_run.MASK_PROBE, sys.executable, *map(str, paths))  # noqa: E731
                self.assertEqual(run(d / "none"), 0)
                self.assertEqual(run(d / "search-only"), 11, "a directory that can be searched passed as masked")
                self.assertEqual(run(d / "read-only"), 11, "a directory that can be listed passed as masked")
                self.assertEqual(run(d / "both"), 11)
                self.assertEqual(run(d / "none", d / "both"), 11)
                self.assertEqual(self.run_probe(owner_run.MASK_PROBE, str(d / "none"), str(d / "none")), 10)
                self.assertEqual(self.run_probe(owner_run.READABLE_PROBE, str(d / "both")), 0)
                self.assertEqual(self.run_probe(owner_run.READABLE_PROBE, str(d / "none")), 1)
                self.assertEqual(self.run_probe(owner_run.READABLE_PROBE, str(d / "read-only")), 1)
                self.assertEqual(self.run_probe(owner_run.READABLE_PROBE, str(d / "search-only")), 1)
            finally:
                for name in modes:
                    (d / name).chmod(0o700)

    def test_the_resolution_probe_really_resolves(self):
        def run(host):
            argv = [a.replace("{python}", sys.executable) for a in owner_run.resolve_argv(host)]
            return subprocess.run(argv, capture_output=True).returncode

        self.assertEqual(run("localhost"), 0)
        self.assertNotEqual(run("does-not-resolve" + "." + "invalid"), 0)  # a no-op probe would pass here
        self.assertIn("-B", owner_run.resolve_argv("x"))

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


class Ready(unittest.TestCase):
    def popen_with(self, data: bytes, keep_open=False):
        r, w = os.pipe()
        os.write(w, data)
        if not keep_open:
            os.close(w)
        else:
            self.addCleanup(os.close, w)
        stdout = os.fdopen(r, "rb")
        self.addCleanup(stdout.close)
        return types_namespace(stdout=stdout)

    def test_only_a_parsed_bounded_message_naming_what_was_asked_for_counts(self):
        good = json.dumps({"listening": "L", "ca": "C"}).encode() + b"\n"
        self.assertTrue(owner_run.read_ready(self.popen_with(good), "L", "C"))
        for data in (b"", b"\n", b"hello\n", b"{not json}\n", json.dumps({"listening": "L"}).encode() + b"\n",
                     json.dumps({"listening": "X", "ca": "C"}).encode() + b"\n", json.dumps({"listening": "L", "ca": "C", "x": 1}).encode() + b"\n",
                     b"x" * 5000 + b"\n", b"\xff\xfe\n", json.dumps(["L", "C"]).encode() + b"\n"):  # fmt: skip
            with self.subTest(data=data[:10]):
                self.assertFalse(owner_run.read_ready(self.popen_with(data), "L", "C"))

    def test_a_silent_child_is_given_up_on_at_the_deadline(self):
        old = owner_run.READY_TIMEOUT_S
        owner_run.READY_TIMEOUT_S = 0.3
        try:
            started = time.monotonic()
            self.assertFalse(owner_run.read_ready(self.popen_with(b"", keep_open=True), "L", "C"))
            self.assertLess(time.monotonic() - started, 5)
            self.assertFalse(owner_run.read_ready(self.popen_with(b"{partial", keep_open=True), "L", "C"))
        finally:
            owner_run.READY_TIMEOUT_S = old


def types_namespace(**kw):
    import types

    return types.SimpleNamespace(**kw)


# --- the whole procedure against a fake machine -------------------------------------------------------------


class Fake(owner_run.System):
    """The machine as the procedure sees it: files in a real temporary directory, group and processes in memory."""

    def __init__(self, tmp: Path, group=False, group_removal=True, wg_fail=None, interrupt=None, stub_stop_fails=False):
        super().__init__({n: f"/trusted/{n}" for n in owner_run.TOOLS})
        self.tmp = tmp
        self.group = group
        self.gid = 4242
        self.group_removal = group_removal
        self.wg_fail = wg_fail
        self.interrupt = interrupt  # (where, signal)
        self.stub_stop_fails = stub_stop_fails
        self.calls: list[list[str]] = []
        self.added = 0
        self.deleted_group = False
        self.alive: dict[int, str] = {}
        self.stopped_units: list[str] = []
        self.kills: list[tuple[int, int]] = []

    def hit(self, where):
        if self.interrupt and self.interrupt[0] == where:
            interrupt, self.interrupt = self.interrupt, None
            os.kill(os.getpid(), interrupt[1])

    def run(self, argv, timeout=30):
        self.calls.append(list(argv))
        assert timeout and timeout > 0
        if argv[1:4] == ["show", "all", argv[3]]:
            if argv[3] == self.wg_fail:
                return hand_run.Bounded(1, f"{MARKER}\n", "")
            return hand_run.Bounded(0, Inventory.GOOD[argv[3]], "")
        if "genpkey" in argv:
            Path(argv[argv.index("-out") + 1]).write_text("throwaway")
        return hand_run.Bounded(0, "", "")

    def public_der(self, key):
        return bytes(range(44))

    def process_start(self, pid):
        return self.alive.get(pid) if pid != os.getpid() else "me"

    def signal_process(self, pid, signum):
        self.kills.append((pid, signum))
        self.alive.pop(pid, None)

    def group_gid(self, name):
        return self.gid if self.group else None

    def add_group(self, name):
        self.hit("group")
        self.group = True
        self.added += 1
        return True

    def del_group(self, name):
        self.deleted_group = self.group_removal
        if self.group_removal:
            self.group = False
        return self.group_removal

    def make_dir(self, path, group):
        os.mkdir(path, 0o700)
        info = os.stat(path)
        self.hit("directory")
        return info.st_dev, info.st_ino

    def rmdir(self, path):
        self.hit("cleanup")
        return super().rmdir(path)

    def stop_unit(self, name):
        self.stopped_units.append(name)
        return True


class StubProcess:
    def __init__(self, system, fails_stop=False):
        self.stdout = io.BytesIO(b"")
        self.pid = 77001
        self.terminated = False
        self.fails_stop = fails_stop
        self.system = system
        system.alive[self.pid] = "stub-start"

    def terminate(self):
        if self.fails_stop:
            raise RuntimeError("cannot stop")
        self.terminated = True
        self.system.alive.pop(self.pid, None)

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.terminated = True
        self.system.alive.pop(self.pid, None)


class Procedure(unittest.TestCase):
    def setUp(self):
        self.tmp = support.tmpdir()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.state_dir = self.root / "state"
        self.build()

    def build(self, **kw):
        import shutil

        for name in ("units", "store"):
            shutil.rmtree(self.root / name, ignore_errors=True)
        self.u = Units(self.root, **kw)
        self.scenario = {
            "wireguard": {"interfaces": []},
            "tern-host-a": HOST,
            "tern-host-b": {**HOST, "units": [user_row()]},
        }
        self.exec_codes = {"mask": 0, "readable": 0, "masked-readable": 1, "resolve": 0, "missing-reported": True}
        self.verdict = {
            "complete": True,
            "leaks": [],
            "schema": [],
            "errorEntries": 0,
            "userUnitsUnread": 0,
            "hostBound": True,
        }
        self.calls: list[list[str]] = []
        self.stub = None
        self.stub_args: list[str] = []
        self.foreign_in_fragments = False
        self.u.keydir.mkdir(parents=True, exist_ok=True)

    def popen(self, argv, **kw):
        self.stub_args = list(argv)
        self.stub_out = Path(argv[argv.index("--out") + 1])
        self.stub_out.mkdir(mode=0o700)
        (self.stub_out / "ca.pem").write_text("ca")
        (self.stub_out / "tls-key.pem").write_text("k")
        self.stub = StubProcess(self.system)
        self.stub_stop_check = None
        if self.after_popen:
            self.after_popen()
        return self.stub

    after_popen = None

    def runner(self, argv, **kw):
        self.calls.append(list(argv))
        assert kw.get("capture_output") is True and kw.get("timeout")
        flat = "\n".join(argv)
        for a in argv:
            if a.startswith("StandardOutput=truncate:"):
                path = Path(a.split("truncate:")[1])
                content = self.scenario[path.stem]
                path.write_text(content if isinstance(content, str) else json.dumps(content))
                if self.foreign_in_fragments:
                    (path.parent / "foreign.txt").write_text("foreign")
                return subprocess.CompletedProcess(argv, 0, "", "")
        if owner_run.MASK_PROBE in flat:
            return subprocess.CompletedProcess(argv, self.exec_codes["mask"], "", "")
        if owner_run.READABLE_PROBE in flat:
            masked = any(a.startswith("InaccessiblePaths=") and str(self.state_dir) in a for a in argv)
            return subprocess.CompletedProcess(
                argv, self.exec_codes["masked-readable"] if masked else self.exec_codes["readable"], "", ""
            )
        if owner_run.RESOLVE_PROBE in flat:
            return subprocess.CompletedProcess(argv, self.exec_codes["resolve"], "", "")
        if "--pipe" in argv:
            out = owner_run.MISSING_KEY_EVENT + "\n" if self.exec_codes["missing-reported"] else ""
            return subprocess.CompletedProcess(argv, 1, out, "")
        (self.stub_out / "verdict-1.json").write_text(json.dumps(self.verdict))
        (self.stub_out / "received-1.json").write_text("{}")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def go(self, system=None, ready=True, **kw):
        self.system = system or Fake(self.root)
        args = argparse.Namespace(
            units_dir=self.u.units, key_id=kw.pop("key_id", "owner-run"), state_dir=str(self.state_dir)
        )
        lines: list[str] = []
        code, left = None, None
        try:
            code, left = owner_run.execute(
                args, system=self.system, popen=self.popen, unit_runner=self.runner, say=lines.append,
                account=("nobody", "/nonexistent/home"), store=str(self.u.store), ready=lambda *a: ready,
            )  # fmt: skip
        finally:
            self.lines = lines
        return code, left, lines

    # --- the passing run ---------------------------------------------------------------------------------
    def test_a_clean_run_passes_and_leaves_nothing(self):
        code, left, lines = self.go()
        self.assertEqual((code, left), (0, []), lines)
        self.assertFalse(self.u.frag.exists())
        self.assertFalse(self.state_dir.exists())
        self.assertEqual((self.system.added, self.system.deleted_group, self.system.group), (1, True, False))
        self.assertTrue(self.stub.terminated)
        self.assertEqual(self.system.kills, [])

    def test_every_external_command_has_a_deadline_and_both_streams_are_captured(self):
        self.go()
        self.assertGreater(len(self.system.calls), 3)  # the inventory, the key
        self.assertTrue(
            all(c[0].startswith("/trusted/") for c in self.system.calls), self.system.calls
        )  # absolute paths
        for argv in self.calls:
            self.assertTrue(argv[0] == "/trusted/systemd-run", argv[0])

    def test_the_production_credential_is_loaded_by_no_run_at_all(self):
        self.assertEqual(self.go()[0], 0)
        senders = [c for c in self.calls if any(a.startswith("LoadCredential=") for a in c)]
        self.assertEqual(len(senders), 6)
        for argv in senders:
            self.assertNotIn(str(self.u.key_source), "\n".join(argv))

    def test_the_interpreter_runs_with_dash_b_everywhere_and_a_dash_key_id_is_one_argument(self):
        self.go(key_id="-x")
        self.assertEqual(self.stub_args[1], "-B")
        self.assertIn("--key-id=-x", self.stub_args)
        probes = [
            c for c in self.calls if owner_run.RESOLVE_PROBE in "\n".join(c) or owner_run.MASK_PROBE in "\n".join(c)
        ]
        self.assertTrue(probes)
        for argv in probes:
            self.assertIn("-B", argv)

    def test_the_endpoint_host_is_read_from_the_sender_configuration(self):
        self.go()
        resolving = [c for c in self.calls if owner_run.RESOLVE_PROBE in "\n".join(c)][0]
        self.assertEqual(resolving[-1], "admin.example.test")

    def test_the_matrix_runs_each_variant_for_each_tern_unit(self):
        self.go()
        for unit in ("fleet-status-tern-host-a", "fleet-status-tern-host-b"):
            runs = [c for c in self.calls if f"--unit={unit}-by-hand" in c]
            self.assertEqual(len(runs), 5, unit)
            self.assertEqual(sum("MemoryDenyWriteExecute=true" in c for c in runs), 3)

    def test_zero_tern_hosts_collects_the_tunnels_and_skips_the_matrix(self):
        self.build(hosts=(), carrier=None)
        self.scenario = {"wireguard": {"interfaces": []}}
        code, left, lines = self.go()
        self.assertEqual((code, left), (0, []), lines)
        self.assertTrue(any("skipped" in ln for ln in lines))
        self.assertFalse(any("hardening matrix: fleet" in ln for ln in lines))

    # --- refusals create nothing -------------------------------------------------------------------------
    def assert_nothing_touched(self, system):
        self.assertEqual((system.calls, system.added, system.group), ([], 0, False))
        self.assertFalse(self.state_dir.exists())
        self.assertFalse(self.u.frag.exists())
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.stub)

    def test_an_existing_fragment_directory_is_refused_and_nothing_is_created(self):
        self.u.frag.mkdir()
        code, left, lines = self.go()
        self.assertEqual((code, left, lines), (2, [], ["refused: fragment-directory-exists"]))
        self.assertTrue(self.u.frag.exists())
        self.assertFalse(self.state_dir.exists())
        self.assertEqual((self.system.calls, self.system.added), ([], 0))

    def test_an_unusable_unit_set_is_refused_and_nothing_is_created(self):
        (self.u.units / "fleet-status-tern-extra.service").symlink_to(self.u.store / "fleet-status-tern-host-a.service")
        code, left, lines = self.go()
        self.assertEqual((code, lines), (2, ["refused: unexpected-unit-set"]))
        self.assert_nothing_touched(self.system)

    def test_a_run_that_is_already_there_is_refused_and_its_group_is_not_touched(self):
        self.state_dir.mkdir()
        system = Fake(self.root, group=True)
        code, _, lines = self.go(system)
        self.assertEqual(code, 2)
        self.assertTrue(lines[0].startswith("refused: state-exists"))
        self.assertEqual((system.calls, system.added, system.deleted_group, system.group), ([], 0, False, True))
        self.assertTrue(self.state_dir.exists())

    def test_two_runs_cannot_remove_each_others_group(self):
        # A second run is refused at the state directory, before it can touch the group the first one made.
        first = Fake(self.root)
        state = owner_run.State(str(self.state_dir), first)
        state.create()
        owner_run.acquire(first, state, str(self.u.frag), ["wireguard.json"])
        self.assertTrue(first.group)
        second = Fake(self.root, group=True)
        code, _, _ = self.go(second)
        self.assertEqual(code, 2)
        self.assertFalse(second.deleted_group)
        self.assertTrue(first.group and self.u.frag.exists())
        self.assertEqual(owner_run.release(first, state), [])

    # --- failures ----------------------------------------------------------------------------------------
    def test_a_collector_that_only_wrote_an_error_marker_fails_without_printing_its_content(self):
        self.scenario["tern-host-a"] = {"error": MARKER}
        code, left, lines = self.go()
        self.assertEqual((code, left), (1, []))
        self.assertIn("fragment-error-marker", "\n".join(lines))
        self.assertNotIn(MARKER, "\n".join(lines))
        self.assertFalse(self.state_dir.exists())

    def test_a_schema_invalid_fragment_prints_a_rule_code_and_no_key_it_chose(self):
        self.scenario["tern-host-a"] = {MARKER: 1, **HOST}
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertIn("fragment-schema:unknown-key", "\n".join(lines))
        self.assertNotIn(MARKER, "\n".join(lines))

    def test_user_units_that_were_not_really_read_fail_the_run(self):
        self.scenario["tern-host-b"] = {**HOST, "units": [user_row("unknown")]}
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertIn("user-units-unread", "\n".join(lines))

    def test_a_stub_verdict_that_is_not_complete_clean_bound_and_read_fails_the_run(self):
        for change in (
            {"complete": False},
            {"leaks": ["x"]},
            {"schema": ["bad"]},
            {"userUnitsUnread": 1},
            {"hostBound": False},
        ):
            with self.subTest(change=change):
                self.setUp()
                self.verdict = {**self.verdict, **change}
                code, _, lines = self.go()
                self.assertEqual(code, 1)
                self.assertTrue(any("stub verdict" in ln and "FAILED" in ln for ln in lines), lines)

    def test_a_missing_key_that_is_not_reported_once_fails_the_run(self):
        self.exec_codes["missing-reported"] = False
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("missing key" in ln and "FAILED" in ln for ln in lines), lines)

    def test_zero_masks_or_the_wrong_masks_fail_the_run(self):
        for masks in (
            [],
            ["-/run/secrets"],
            owner_run.expected_masks("/x/y/k"),
            [*owner_run.expected_masks("/prod/area/key"), "-/extra"],
        ):
            with self.subTest(masks=masks):
                self.setUp()
                self.build(masks=masks)
                code, _, lines = self.go()
                self.assertEqual(code, 1)
                self.assertTrue(
                    any("masked paths are the expected set" in ln and "FAILED" in ln for ln in lines), lines
                )

    def test_a_key_directory_that_does_not_exist_cannot_be_probed(self):
        self.u.keydir.rmdir()
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("key's directory exists" in ln and "FAILED" in ln for ln in lines))

    def test_the_probes_name_what_failed(self):
        for value, name in ((11, "masked-path-readable"), (10, "probe-control-unreadable")):
            self.setUp()
            self.exec_codes["mask"] = value
            code, _, lines = self.go()
            self.assertEqual(code, 1)
            self.assertIn(name, "\n".join(lines))

    def test_the_control_tells_masking_from_ordinary_denial(self):
        self.exec_codes["readable"] = 1
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("readable without a mask" in ln and "FAILED" in ln for ln in lines))
        self.setUp()
        self.exec_codes["masked-readable"] = 0
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("unreadable once masked" in ln and "mask-mechanism-ineffective" in ln for ln in lines))

    def test_a_failing_resolution_fails_the_run(self):
        self.exec_codes["resolve"] = 1
        code, _, lines = self.go()
        self.assertEqual(code, 1)
        self.assertTrue(any("resolves" in ln and "FAILED" in ln for ln in lines))

    def test_an_inventory_that_cannot_be_collected_stops_everything_and_cleans_up(self):
        for what, name in (("peers", "wg-peers"), ("endpoints", "wg-endpoints"), ("allowed-ips", "wg-allowed-ips")):
            with self.subTest(what):
                self.setUp()
                code, left, lines = self.go(Fake(self.root, wg_fail=what))
                self.assertEqual((code, left), (1, []))
                self.assertIn(f"inventory: FAILED {name}", lines)
                self.assertNotIn(MARKER, "\n".join(lines))
                self.assertEqual(self.calls, [], "a unit ran with an incomplete leak inventory")
                self.assertFalse(self.u.frag.exists() or self.state_dir.exists())
                self.assertTrue(self.system.deleted_group)

    def test_a_stub_that_is_not_ready_stops_the_run(self):
        code, left, lines = self.go(ready=False)
        self.assertEqual((code, left), (1, []))
        self.assertTrue(any("stub: started" in ln and "stub-not-ready" in ln for ln in lines))
        self.assertEqual(self.calls, [])
        self.assertTrue(self.stub.terminated)
        self.assertFalse(self.state_dir.exists())

    # --- cleanup, interruption and recovery --------------------------------------------------------------
    def test_a_group_that_cannot_be_removed_changes_the_verdict_and_is_named(self):
        code, left, lines = self.go(Fake(self.root, group_removal=False))
        self.assertEqual((code, left), (3, ["left-behind:group"]))
        self.assertFalse(self.u.frag.exists())
        self.assertFalse(self.state_dir.exists())  # the independent cleanup actions still ran

    def test_a_file_nobody_here_created_is_preserved_and_reported(self):
        self.foreign_in_fragments = True
        code, left, _ = self.go()
        self.assertEqual((code, left), (3, ["left-behind:fragment-directory"]))
        self.assertEqual([p.name for p in self.u.frag.iterdir()], ["foreign.txt"])
        self.assertTrue(self.system.deleted_group)  # the group was still removed
        self.assertFalse(self.state_dir.exists())

    def interrupted(self, where, signum, expect_group=True):
        system = Fake(self.root, interrupt=(where, signum))
        if where == "stub":
            self.after_popen = lambda: os.kill(os.getpid(), signum)
        code, left, _ = self.go(system)
        self.assertEqual((code, left), (130, []), (where, signum))
        self.assertFalse(self.u.frag.exists(), "the fragment directory was left behind")
        self.assertFalse(self.state_dir.exists(), "the state directory was left behind")
        if expect_group:
            self.assertFalse(system.group, "the group was left behind")
        return system

    def test_every_catchable_termination_signal_unwinds_at_every_stage(self):
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
            for where in ("group", "directory", "stub", "cleanup"):
                with self.subTest(signal=signum.name, where=where):
                    self.setUp()
                    self.after_popen = None
                    self.interrupted(where, signum)

    def test_an_interrupt_after_the_stub_exists_stops_it(self):
        self.setUp()
        system = self.interrupted("stub", signal.SIGTERM)
        self.assertTrue(self.stub.terminated)
        self.assertEqual(system.kills, [])

    def test_cleanup_actions_are_independent_when_one_fails(self):
        class Broken(Fake):
            def rmdir(self, path):
                if path.endswith("/control"):
                    raise OSError("boom")
                return super().rmdir(path)

        code, left, _ = self.go(Broken(self.root))
        self.assertEqual(code, 3)
        self.assertIn("left-behind:control-directory", left)
        self.assertFalse(self.u.frag.exists())
        self.assertTrue(self.system.deleted_group)

    def test_the_record_names_each_resource_with_its_identity_before_the_run_can_be_killed(self):
        system = Fake(self.root)
        state = owner_run.State(str(self.state_dir), system)
        state.create()
        owner_run.acquire(system, state, str(self.u.frag), ["wireguard.json", "tern-host-a.json"])
        data = json.loads((self.state_dir / "private" / "record.json").read_text())
        info = os.stat(self.u.frag)
        self.assertEqual(data["fragments"]["ino"], info.st_ino)
        self.assertEqual(data["fragments"]["files"], ["wireguard.json", "tern-host-a.json"])
        self.assertEqual((data["group"]["created"], data["group"]["gid"]), (True, 4242))
        self.assertEqual(stat.S_IMODE((self.state_dir / "private" / "record.json").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.state_dir / "private").stat().st_mode), 0o700)
        # A unit's dynamic user must reach the handoff files through the state directory, and nothing else in it.
        self.assertEqual(stat.S_IMODE(self.state_dir.stat().st_mode), 0o711)
        self.assertEqual(stat.S_IMODE((self.state_dir / "handoff").stat().st_mode), 0o755)
        owner_run.release(system, state)

    def abandoned(self, group=True):
        """A run that was killed without cleaning up: a record, the group, the directory."""
        system = Fake(self.root)
        state = owner_run.State(str(self.state_dir), system)
        state.record.pid = 999999
        state.record.start = "gone"
        state.create()
        owner_run.acquire(system, state, str(self.u.frag), ["wireguard.json"])
        (self.u.frag / "wireguard.json").write_text("{}")
        return system, state

    def recover(self, system):
        args = argparse.Namespace(state_dir=str(self.state_dir))
        lines: list[str] = []
        return owner_run.recover(args, system, lines.append), lines

    def test_recovery_removes_exactly_what_the_killed_run_created(self):
        system, state = self.abandoned()
        code, lines = self.recover(system)
        self.assertEqual(code, 0, lines)
        self.assertFalse(self.u.frag.exists())
        self.assertFalse(self.state_dir.exists())
        self.assertTrue(system.deleted_group)
        self.assertIn("LEFT BEHIND: none", lines)

    def test_recovery_after_a_real_kill_with_the_signal_that_cannot_be_caught(self):
        script = textwrap.dedent(
            f"""
            import os, signal, sys
            sys.path.insert(0, {str(TOOLS)!r})
            sys.path.insert(0, {str(support.ROOT / "tests")!r})
            import test_tools as t, owner_run
            from pathlib import Path
            system = t.Fake(Path({str(self.root)!r}))
            state = owner_run.State({str(self.state_dir)!r}, system)
            state.create()
            owner_run.acquire(system, state, {str(self.u.frag)!r}, ["wireguard.json"])
            os.kill(os.getpid(), signal.SIGKILL)
            """
        )
        proc = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True)
        self.assertEqual(proc.returncode, -signal.SIGKILL, proc.stderr)
        self.assertTrue(self.u.frag.exists() and self.state_dir.exists())  # what a kill leaves
        system = Fake(self.root, group=True)
        code, lines = self.recover(system)
        self.assertEqual(code, 0, lines)
        self.assertFalse(self.u.frag.exists() or self.state_dir.exists())
        self.assertTrue(system.deleted_group)

    def test_recovery_never_removes_by_name_alone(self):
        system, state = self.abandoned()
        # The directory was replaced by another one with the same name: it is not the recorded one.
        os.rmdir(self.u.frag) if not list(self.u.frag.iterdir()) else (self.u.frag / "wireguard.json").unlink()
        os.rmdir(self.u.frag)
        self.u.frag.mkdir()
        (self.u.frag / "precious").write_text("x")
        system.gid = 9999  # and the group of that name is another one now
        code, lines = self.recover(system)
        self.assertEqual(code, 3)
        self.assertTrue((self.u.frag / "precious").exists())
        self.assertFalse(system.deleted_group)
        self.assertTrue(
            any("left-behind:fragment-directory" in ln and "left-behind:group" in ln for ln in lines), lines
        )

    def test_recovery_leaves_an_unconfirmed_creation_alone_and_says_so(self):
        system = Fake(self.root)
        state = owner_run.State(str(self.state_dir), system)
        state.record.pid, state.record.start = 999999, "gone"
        state.create()
        # Killed after the intent was recorded and the directory made, before its identity was recorded.
        state.record.fragments = {"intent": True, "path": str(self.u.frag), "files": []}
        state.save()
        self.u.frag.mkdir()
        system.group = True
        state.record.group = {"intent": True, "created": False}
        state.save()
        code, lines = self.recover(system)
        self.assertEqual(code, 3)
        self.assertTrue(self.u.frag.exists() and system.group and not system.deleted_group)
        self.assertTrue(
            any("left-behind:fragment-directory" in ln and "left-behind:group" in ln for ln in lines), lines
        )

    def test_recovery_refuses_while_the_run_is_still_alive(self):
        system, state = self.abandoned()
        system.alive[state.record.pid] = state.record.start
        code, lines = self.recover(system)
        self.assertEqual(code, 2)
        self.assertTrue(self.u.frag.exists() and self.state_dir.exists())

    def test_recovery_with_nothing_to_recover_and_with_an_unreadable_record(self):
        self.assertEqual(self.recover(Fake(self.root))[0], 0)
        self.state_dir.mkdir()
        (self.state_dir / "private").mkdir()
        (self.state_dir / "private" / "record.json").write_text("not json")
        code, lines = self.recover(Fake(self.root))
        self.assertEqual(code, 1)
        self.assertTrue(self.state_dir.exists())

    def test_recovery_stops_the_recorded_stub_by_identity_and_the_recorded_units(self):
        system, state = self.abandoned()
        state.record.stub = {"pid": 5150, "start": "s1"}
        state.record.units = ["fleet-status-wireguard-by-hand.service"]
        state.save()
        system.alive[5150] = "s1"
        self.assertEqual(self.recover(system)[0], 0)
        self.assertIn((5150, signal.SIGTERM), system.kills)
        self.assertEqual(system.stopped_units, ["fleet-status-wireguard-by-hand.service"])
        # A reused process id (another start time) is not touched.
        system2, state2 = self.abandoned()
        state2.record.stub = {"pid": 5151, "start": "old"}
        state2.save()
        system2.alive[5151] = "new"
        self.recover(system2)
        self.assertNotIn((5151, signal.SIGTERM), system2.kills)


if __name__ == "__main__":
    unittest.main()
