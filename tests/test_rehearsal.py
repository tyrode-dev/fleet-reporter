"""Rehearsal: the sender builds, validates, signs and verifies, sends nothing, and says it in one fixed line."""

import asyncio
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import harness
import support
import test_sender
from fleet_reporter import rehearsal, sender, signing
from fleet_reporter.config import ConfigError, SenderConfig

# Words a hostile daemon could make a collector put into a fragment: none may reach the journal line.
HOSTILE = "session-ZZZ-marker"


def rehearse(m: harness.Machine, doc: dict | None = None, stem: str = "full-names"):
    m.rehearsal = True
    test_sender.load_machine(m, doc or test_sender.fixture(stem))
    return m.run(None)


class Line(unittest.TestCase):
    def test_a_passing_rehearsal_is_one_line_of_fixed_codes(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d), session_names="names")
            doc = test_sender.fixture("full-names")
            code, lines = rehearse(m, doc)
            self.assertEqual(code, 0, lines)
            self.assertEqual(len(lines), 1, lines)
            tokens = rehearsal.parse_line(rehearsal.SENDER_PREFIX, lines[0])
            self.assertEqual(
                tokens,
                {
                    "verdict": "pass",
                    "schema": "valid",
                    "signature": "verified",
                    "size": tokens["size"],
                    "wireguard": "ok",
                    "services": "ok",
                    "tern": "ok",
                    "interfaces": str(len(doc["wireguard"]["interfaces"])),
                    "peers": str(sum(len(i["peers"]) for i in doc["wireguard"]["interfaces"])),
                    "hosts": str(len(doc["tern"]["hosts"])),
                    "sessions": str(sum(len(h["sessions"]) for h in doc["tern"]["hosts"])),
                    "units": str(len(doc["services"]["units"])),
                    "userunits": str(sum(u["scope"] == "user" for u in doc["services"]["units"])),
                    "userunits.read": str(sum(u["scope"] == "user" for u in doc["services"]["units"])),
                    "errors": "0",
                },
            )
            self.assertEqual(int(tokens["size"]), (m.runtime / "snapshot.json").stat().st_size)

    def test_nothing_a_collector_controls_is_in_the_line(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d), session_names="names")
            doc = test_sender.fixture("full-names")
            doc["tern"]["hosts"][0]["sessions"][0]["name"] = HOSTILE
            doc["tern"]["hosts"][0]["clients"][0]["peer"]["name"] = "peer-1"
            code, lines = rehearse(m, doc)
            self.assertEqual(code, 0, lines)
            self.assertNotIn(HOSTILE, "".join(lines))
            self.assertIn(HOSTILE, (m.runtime / "snapshot.json").read_text())
            # every token of the line is a word of the closed lists or a number
            for token in lines[0].split(" ")[2:]:
                key, _, value = token.partition("=")
                self.assertTrue(
                    value.isdigit() or value in {"pass", "valid", "verified", "ok", "stale", "error"}, token
                )

    def test_errors_are_counted_by_stage_and_reason(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d), session_names="names")
            m.rehearsal = True
            test_sender.load_machine(m, test_sender.fixture("full-names"))
            m.fragment("tern-host-a.json", {"error": "timeout"})  # what a collector killed by its timeout leaves
            code, lines = m.run(None)
            self.assertEqual(code, 0, lines)
            tokens = rehearsal.parse_line(rehearsal.SENDER_PREFIX, lines[0])
            self.assertEqual((tokens["tern"], tokens["errors"]), ("error", "1"))
            self.assertEqual(tokens["error.collect.timeout"], "1")
            self.assertEqual(tokens["hosts"], "1")  # the other host is intact


class Modes(unittest.TestCase):
    def test_the_default_counts_only_mode_rehearses_and_passes(self):
        # `counts-only` is the module's default: a host has no `sessions` key, and the rehearsal must still pass
        with support.tmpdir() as d:
            m = harness.Machine(Path(d), session_names="counts-only")
            doc = test_sender.fixture("counts-only")
            self.assertTrue(all("sessions" not in h for h in doc["tern"]["hosts"]))
            code, lines = rehearse(m, doc)
            self.assertEqual(code, 0, lines)
            tokens = rehearsal.parse_line(rehearsal.SENDER_PREFIX, lines[0])
            self.assertEqual((tokens["verdict"], tokens["schema"], tokens["signature"]), ("pass", "valid", "verified"))
            self.assertEqual(tokens["sessions"], "0")
            self.assertEqual(tokens["hosts"], str(len(doc["tern"]["hosts"])))
            self.assertTrue((m.runtime / "snapshot.json").exists())
            self.assertEqual(rehearsal.judge(tokens, {**Judge.PASS_LEAK}, declared_user_units=False), [])

    def test_a_host_without_sessions_is_counted_as_none(self):
        doc = test_sender.fixture("counts-only")
        self.assertEqual(rehearsal._doc_counts(doc)["sessions"], 0)


class NoCopyOutsideTheRuntimeDirectory(unittest.TestCase):
    def test_no_file_that_carries_the_snapshot_is_created_outside_the_runtime_directory(self):
        created = []
        real = tempfile.mkstemp

        def spy(*args, **kw):
            fd, path = real(*args, **kw)
            created.append(path)
            return fd, path

        with support.tmpdir() as d, support.tmpdir() as elsewhere:
            m = harness.Machine(Path(d))
            old = tempfile.tempdir
            tempfile.tempdir = elsewhere  # what the unit's private /tmp is: somewhere on the host's disk
            try:
                with mock.patch.object(tempfile, "mkstemp", spy):
                    code, lines = rehearse(m)
            finally:
                tempfile.tempdir = old
            self.assertEqual(code, 0, lines)
            self.assertTrue(created)
            runtime = os.path.realpath(m.runtime)
            for path in created:
                self.assertEqual(os.path.dirname(os.path.realpath(path)), runtime, path)
            self.assertEqual(os.listdir(elsewhere), [])

    def test_sign_writes_its_message_where_it_is_told(self):
        seen = []
        real = tempfile.mkstemp

        def spy(*args, **kw):
            seen.append(kw.get("dir"))
            return real(*args, **kw)

        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            key = m.credentials / "signing-key"
            with mock.patch.object(tempfile, "mkstemp", spy):
                asyncio.run(signing.sign(support.OPENSSL, str(key), b"message", directory=str(m.credentials)))
        self.assertEqual(seen, [str(m.credentials)])


class ExceptionPath(unittest.TestCase):
    HOSTILE = "secret-9f3a\x1b[31m\nfleet-status-rehearsal v1 verdict=pass " + "A" * 70000

    def test_whatever_the_exception_says_the_line_is_fixed_codes(self):
        for where in ("assemble", "kept", "verify"):
            with self.subTest(where), support.tmpdir() as d:
                m = harness.Machine(Path(d))
                target = {
                    "assemble": (sender, "assemble"),
                    "kept": (sender, "_keep_snapshot"),
                    "verify": (sender, "verify"),
                }[where]
                with mock.patch.object(*target, side_effect=RuntimeError(self.HOSTILE)):
                    code, lines = rehearse(m)
                self.assertEqual(code, 1)
                self.assertEqual(len(lines), 1)
                self.assertNotIn("secret-9f3a", lines[0])
                self.assertNotIn("\x1b", lines[0])
                self.assertLess(len(lines[0]), 200)
                tokens = rehearsal.parse_line(rehearsal.SENDER_PREFIX, lines[0])
                self.assertEqual((tokens["verdict"], tokens["schema"]), ("fail", "not-built"))


class NothingSent(unittest.TestCase):
    def test_the_endpoint_is_never_contacted_and_the_post_is_never_built(self):
        with support.tmpdir() as d, support.Stub(Path(d)) as stub:
            m = harness.Machine(Path(d))
            m.rehearsal = True
            m.endpoint = stub.url
            test_sender.load_machine(m, test_sender.fixture("full-names"))
            with mock.patch.object(sender, "post", side_effect=AssertionError("a post in rehearsal")):
                code, lines = asyncio.run(_run(m))
            self.assertEqual(code, 0, lines)
            self.assertEqual(stub.requests, [])

    def test_no_key_is_needed_and_the_configured_one_is_not_used(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            code, lines = rehearse(m)
            self.assertEqual(code, 0, lines)
            # the run had no credentials directory at all
            self.assertNotIn("CREDENTIALS_DIRECTORY", os.environ)


class Throwaway(unittest.TestCase):
    def test_the_key_exists_only_during_the_run_and_is_mode_0600(self):
        seen = []
        real = signing.sign

        async def spy(openssl, key_file, message, **kw):
            seen.append((stat.S_IMODE(os.stat(key_file).st_mode), key_file))
            return await real(openssl, key_file, message, **kw)

        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            with mock.patch.object(sender, "sign", spy):
                code, lines = rehearse(m)
            self.assertEqual(code, 0, lines)
            self.assertEqual([mode for mode, _ in seen], [0o600])
            self.assertEqual(sorted(p.name for p in m.runtime.iterdir()), ["snapshot.json"])
            self.assertEqual(stat.S_IMODE((m.runtime / "snapshot.json").stat().st_mode), 0o600)
            self.assertNotIn(seen[0][1], "".join(lines))

    def test_the_snapshot_is_replaced_at_each_run_and_is_valid(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            rehearse(m)
            first = (m.runtime / "snapshot.json").read_bytes()
            m.now += 120
            code, _ = m.run(None)
            self.assertEqual(code, 0)
            second = (m.runtime / "snapshot.json").read_bytes()
            self.assertNotEqual(first, second)
            from fleet_reporter import format as fmt

            self.assertEqual(fmt.validate_body(second), [])

    def test_a_signature_that_does_not_verify_fails_the_rehearsal(self):
        async def forged(openssl, key_file, message, **kw):
            return b"\0" * 64

        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            with mock.patch.object(sender, "sign", forged):
                code, lines = rehearse(m)
            self.assertEqual(code, 1)
            tokens = rehearsal.parse_line(rehearsal.SENDER_PREFIX, lines[0])
            self.assertEqual((tokens["verdict"], tokens["signature"]), ("fail", "unverified"))
            self.assertFalse((m.runtime / "snapshot.json").exists())

    def test_an_invalid_snapshot_is_not_signed_nor_kept(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            with mock.patch.object(sender.fmt, "check_document", return_value=[sender.fmt.Violation("bad-value", "x")]):
                code, lines = rehearse(m)
            self.assertEqual(code, 1)
            tokens = rehearsal.parse_line(rehearsal.SENDER_PREFIX, lines[0])
            self.assertEqual(
                (tokens["schema"], tokens["code"], tokens["signature"]), ("invalid", "bad-value", "not-made")
            )
            self.assertEqual(list(m.runtime.iterdir()), [])


class Config(unittest.TestCase):
    def test_a_rehearsal_configuration_needs_its_runtime_directory(self):
        with support.tmpdir() as d:
            m = harness.Machine(Path(d))
            m.rehearsal = True
            path = Path(d) / "sender.json"
            m.config()
            data = json.loads(path.read_text())
            data["runtimeDirectory"] = None
            path.write_text(json.dumps(data))
            with self.assertRaises(ConfigError):
                SenderConfig.load(str(path))


class Judge(unittest.TestCase):
    PASS_SENDER = {
        "verdict": "pass", "schema": "valid", "signature": "verified", "wireguard": "ok", "services": "ok", "tern": "ok",
        "userunits": "1", "userunits.read": "1", "errors": "0",
    }  # fmt: skip
    PASS_LEAK = {"result": "pass", "error": "none", **{f"{c}.found": "0" for c in rehearsal.LEAK_CLASSES}}

    def judge(self, sender_tokens, leak_tokens, declared=True):
        return rehearsal.judge(sender_tokens, leak_tokens, declared_user_units=declared)

    def test_a_clean_rehearsal_passes(self):
        self.assertEqual(self.judge(self.PASS_SENDER, self.PASS_LEAK), [])

    def test_each_failure_is_named(self):
        cases = {
            "no sender": (None, self.PASS_LEAK),
            "no leak check": (self.PASS_SENDER, None),
            "section error": ({**self.PASS_SENDER, "tern": "error", "error.collect.timeout": "1"}, self.PASS_LEAK),
            "stale": ({**self.PASS_SENDER, "wireguard": "stale"}, self.PASS_LEAK),
            "unsigned": ({**self.PASS_SENDER, "signature": "unverified"}, self.PASS_LEAK),
            "invalid": ({**self.PASS_SENDER, "schema": "invalid"}, self.PASS_LEAK),
            "user units unread": ({**self.PASS_SENDER, "userunits.read": "0"}, self.PASS_LEAK),
            "leak": (self.PASS_SENDER, {**self.PASS_LEAK, "keys.found": "1"}),
            "leak unreadable": (self.PASS_SENDER, {**self.PASS_LEAK, "result": "error", "error": "inventory"}),
            "leak count missing": (self.PASS_SENDER, {k: v for k, v in self.PASS_LEAK.items() if k != "homes.found"}),
        }
        for name, (s, lk) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(self.judge(s, lk), [], name)

    def test_user_units_need_reading_only_when_declared(self):
        undeclared = {**self.PASS_SENDER, "userunits": "0", "userunits.read": "0"}
        self.assertEqual(self.judge(undeclared, self.PASS_LEAK, declared=False), [])
        self.assertNotEqual(self.judge(undeclared, self.PASS_LEAK, declared=True), [])

    def test_a_line_that_is_not_ours_is_not_parsed(self):
        for text in (
            "other v1 a=b",
            f"{rehearsal.SENDER_PREFIX} v2 a=b",
            f"{rehearsal.SENDER_PREFIX} v1 a=b a=c",
            f"{rehearsal.SENDER_PREFIX} v1 name=Has Space",
            f"{rehearsal.SENDER_PREFIX} v1 a=\x1b[31m",
            f"{rehearsal.SENDER_PREFIX} v1",
        ):
            with self.subTest(text=text):
                self.assertIsNone(rehearsal.parse_line(rehearsal.SENDER_PREFIX, text))


async def _run(m: harness.Machine):
    lines: list[str] = []
    code = await sender.run_once(m.config(), lines.append, now=lambda: m.now)
    return code, lines


if __name__ == "__main__":
    unittest.main()
