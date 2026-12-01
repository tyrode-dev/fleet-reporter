"""The sender against the published fixtures, hostile fragments, the closed lists of terminal events and the signature."""

import base64
import calendar
import json
import os
import re
import time
import unittest
from pathlib import Path

import harness
import support
from fleet_reporter import format as fmt
from fleet_reporter import sender, signing
from fleet_reporter.events import TerminalEvents
from fleet_reporter.fragments import MAX_FRAGMENT_BYTES

FIXTURES = support.ROOT / "fixtures" / "v1"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
SKIPPED = ("valid/at-limits-wireguard.json", "valid/counter-integral-spelling.json")
EVENT_RE = re.compile(
    r"evt=fleet\.collector\.terminal stage=(\w+) reason=([a-z-]+) section=(sender|wireguard|services|user-units|tern\.[a-z0-9-]+)"
)


def fixture(stem: str) -> dict:
    return json.loads((FIXTURES / "valid" / f"{stem}.json").read_text(encoding="utf-8"))


def load_machine(m: harness.Machine, doc: dict) -> None:
    """Write the fragments and unit states that make the sender assemble `doc`."""
    m.host = doc["host"]
    m.now = float(calendar.timegm(time.strptime(doc["collectedAt"], "%Y-%m-%dT%H:%M:%SZ")))
    m.tern_hosts = tuple(h["id"] for h in doc["tern"]["hosts"])
    m.system_units = [f"{u['id']}.service" for u in doc["services"]["units"] if u["scope"] == "system"]
    user_units = [u for u in doc["services"]["units"] if u["scope"] == "user"]
    m.user_units = [f"{u['id']}.service" for u in user_units]
    names = {p["name"] for i in doc["wireguard"]["interfaces"] for p in i["peers"]}
    for h in doc["tern"]["hosts"]:
        names |= {c["peer"]["name"] for c in h["clients"] if c["peer"] and c["peer"]["source"] == "inventory"}
    m.inventory = sorted(names - {"unknown"})
    m.wireguard_interfaces = [i["name"] for i in doc["wireguard"]["interfaces"]]
    m.system_entries = [u for u in doc["services"]["units"] if u["scope"] == "system"]
    m.fragment("wireguard.json", {"interfaces": doc["wireguard"]["interfaces"]})
    if user_units:
        m.fragment("user-units.json", {"units": user_units})
    for h in doc["tern"]["hosts"]:
        m.fragment(f"tern-{h['id']}.json", {k: v for k, v in h.items() if k != "id"})


def posted(stub: support.Stub) -> dict:
    assert len(stub.requests) == 1, len(stub.requests)
    return json.loads(stub.requests[0]["body"])


class AssemblyAgainstFixtures(unittest.TestCase):
    """Assembly and signing reproduce a published fixture from the fragments it implies."""

    def run_fixture(self, stem: str, mode: str, tweak=None, expect_events=()):
        with support.tmpdir() as d, support.Stub(Path(d)) as stub:
            root = Path(d) / "machine"
            root.mkdir()
            m = harness.Machine(root, session_names=mode)
            doc = fixture(stem)
            load_machine(m, doc)
            if tweak:
                tweak(m)
            code, lines = m.run(stub)
            self.assertEqual(code, 0, lines)
            body = posted(stub)
            self.assertEqual(body, doc)
            self.assertEqual(fmt.validate_body(stub.requests[0]["body"]), [])
            self.assertEqual([EVENT_RE.fullmatch(x).groups() for x in lines], list(expect_events))
            self.check_signature(m, stub, root)
            return m, lines

    def check_signature(self, m, stub, root):
        req = stub.requests[0]
        headers = {k.lower(): v for k, v in req["headers"].items()}
        self.assertEqual(headers["content-type"], "application/json")
        self.assertEqual(headers["x-socle-key"], m.key_id)
        self.assertEqual(headers["x-socle-timestamp"], str(int(m.now)))
        signature = base64.b64decode(headers["x-socle-signature"], validate=True)
        self.assertEqual(len(signature), 64)
        # The signed bytes are built here from the written definition, not with the code under test.
        message = f"socle.ingest/v1\n{m.endpoint}\n{m.key_id}\n{int(m.now)}\n".encode() + req["body"]
        self.assertTrue(support.verify(m.public, message, signature, root))
        self.assertFalse(support.verify(m.public, message + b" ", signature, root))
        self.assertEqual(req["path"], "/api/fleet-status/ingest")

    def test_every_valid_fixture_that_fits_a_fragment_is_reproduced(self):
        reproduced = []
        for entry in MANIFEST["fixtures"]:
            # Not reproducible from fragments: eight full interfaces exceed the 16 KiB of one fragment, and a counter's
            # spelling (1.0, 1e3) does not survive the collectors, which write integers.
            if entry["expect"] != "valid" or entry["file"] in SKIPPED:
                continue
            stem = Path(entry["file"]).stem
            with self.subTest(stem):
                getattr(self, f"fixture_{stem.replace('-', '_')}")(entry["sessionNames"])
                reproduced.append(stem)
        self.assertEqual(len(reproduced), 8)

    def fixture_full_names(self, mode):
        self.run_fixture("full-names", mode)

    def fixture_counts_only(self, mode):
        self.run_fixture("counts-only", mode)

    def fixture_empty_zero_states(self, mode):
        self.run_fixture("empty-zero-states", mode)

    def fixture_partial_tern_error(self, mode):
        def tweak(m):
            m.tern_hosts = ("host-a", "host-b")
            m.fragment("tern-host-b.json", {"error": "unavailable"})

        self.run_fixture(
            "partial-tern-error",
            mode,
            tweak,
            expect_events=[("collect", "unavailable", "tern.host-b")],
        )

    def fixture_partial_wireguard_error(self, mode):
        def tweak(m):
            frag = {
                "interfaces": [
                    {
                        "name": "wg-a",
                        "peers": [
                            {"name": "peer-9", "lastHandshakeAgeS": 1, "keepalive": False, "rxBytes": 0, "txBytes": 0}
                        ],
                    }
                ]
            }
            m.fragment("wireguard.json", frag)
            m.inventory = ["peer-1"]
            m.wireguard_interfaces = ["wg-a"]

        self.run_fixture(
            "partial-wireguard-error", mode, tweak, expect_events=[("handoff", "unknown-peer-name", "wireguard")]
        )

    def fixture_partial_all_sections_error(self, mode):
        def tweak(m):
            m.tern_hosts = ("host-a", "host-b")
            m.fragment("system-units.json", {"error": "exit-failure"})
            m.fragment("wireguard.json", {"error": "timeout"})
            m.fragment("tern-host-a.json", b" " * (MAX_FRAGMENT_BYTES + 1))
            m.fragment("tern-host-b.json", b"")

        self.run_fixture(
            "partial-all-sections-error",
            mode,
            tweak,
            expect_events=[
                ("collect", "timeout", "wireguard"),
                ("collect", "exit-failure", "services"),
                ("handoff", "oversize", "tern.host-a"),
                ("collect", "no-output", "tern.host-b"),
            ],
        )

    def fixture_at_limits_services_and_tern(self, mode):
        self.run_fixture("at-limits-services-and-tern", mode)

    def fixture_stale_sections(self, mode):
        def tweak(m):
            for p in m.fragments.iterdir():
                os.utime(p, (m.now - 151, m.now - 151))

        self.run_fixture("stale-sections", mode, tweak)

    def test_a_fragment_just_inside_the_age_limit_is_fresh(self):
        with support.tmpdir() as d, support.Stub(Path(d)) as stub:
            root = Path(d) / "machine"
            root.mkdir()
            m = harness.Machine(root)
            load_machine(m, fixture("full-names"))
            for p in m.fragments.iterdir():
                os.utime(p, (m.now - 150, m.now - 150))
            self.assertEqual(m.run(stub)[0], 0)
            self.assertEqual(posted(stub)["wireguard"]["status"], "ok")


class Hostile(unittest.TestCase):
    """Fragments are untrusted: each refusal is classified, one event, and the other sections still arrive."""

    def setUp(self):
        self.tmp = support.tmpdir()
        self.root = Path(self.tmp.name) / "machine"
        self.root.mkdir()
        self.m = harness.Machine(self.root)
        self.doc = fixture("full-names")
        load_machine(self.m, self.doc)
        self.stub = support.Stub(Path(self.tmp.name)).__enter__()

    def tearDown(self):
        self.stub.__exit__()
        self.tmp.cleanup()

    def expect(self, section_name: str, stage: str, reason: str):
        code, lines = self.m.run(self.stub)
        self.assertEqual(code, 0, lines)
        self.assertEqual([EVENT_RE.fullmatch(x).groups() for x in lines], [(stage, reason, section_name)])
        body = posted(self.stub)
        self.assertEqual(fmt.validate_body(self.stub.requests[0]["body"]), [])
        self.assertEqual(body["errors"], [{"section": section_name, "stage": stage, "reason": reason}])
        return body

    def test_a_symlink_is_not_followed(self):
        target = self.root / "outside.json"
        target.write_text(json.dumps({"interfaces": []}))
        (self.m.fragments / "wireguard.json").unlink()
        (self.m.fragments / "wireguard.json").symlink_to(target)
        body = self.expect("wireguard", "handoff", "not-regular-file")
        self.assertEqual(body["wireguard"], {"status": "error", "interfaces": []})

    def test_a_named_pipe_is_refused_without_blocking(self):
        (self.m.fragments / "wireguard.json").unlink()
        os.mkfifo(self.m.fragments / "wireguard.json")
        self.expect("wireguard", "handoff", "not-regular-file")

    def test_a_directory_is_refused(self):
        (self.m.fragments / "tern-host-b.json").unlink()
        (self.m.fragments / "tern-host-b.json").mkdir()
        self.expect("tern.host-b", "handoff", "not-regular-file")

    def test_an_oversized_file_is_refused(self):
        self.m.fragment("tern-host-a.json", b"x" * (MAX_FRAGMENT_BYTES + 1))
        self.expect("tern.host-a", "handoff", "oversize")

    def test_a_file_of_exactly_the_limit_is_read(self):
        padded = json.dumps({"interfaces": []}).encode().ljust(MAX_FRAGMENT_BYTES)
        self.m.fragment("wireguard.json", padded)
        code, lines = self.m.run(self.stub)
        self.assertEqual((code, lines), (0, []))

    def test_malformed_content_is_replaced_by_an_error_marker(self):
        for bad in (b"{ not json", b"[]", b'{"interfaces": [], "interfaces": []}', b"\xff\xfe", b"NaN"):
            with self.subTest(bad=bad):
                self.stub.requests.clear()
                self.m.fragment("wireguard.json", bad)
                self.expect("wireguard", "handoff", "invalid")

    def test_the_section_comes_from_the_file_name_not_from_the_content(self):
        self.m.fragment("wireguard.json", {"section": "services", "interfaces": []})
        self.expect("wireguard", "handoff", "invalid")
        self.stub.requests.clear()
        self.m.fragment("wireguard.json", self.doc["tern"]["hosts"][0])  # a Tern host's content in the wrong file
        self.expect("wireguard", "handoff", "invalid")

    def test_an_unknown_key_anywhere_is_refused(self):
        frag = {
            "interfaces": [
                {
                    "name": "wg-a",
                    "peers": [
                        {
                            "name": "peer-1",
                            "lastHandshakeAgeS": 1,
                            "keepalive": True,
                            "rxBytes": 1,
                            "txBytes": 1,
                            "endpoint": "x",
                        }
                    ],
                }
            ]
        }
        self.m.fragment("wireguard.json", frag)
        self.expect("wireguard", "handoff", "invalid")

    def test_a_peer_name_outside_the_inventory_is_refused(self):
        frag = {
            "interfaces": [
                {
                    "name": "wg-a",
                    "peers": [
                        {"name": "stranger", "lastHandshakeAgeS": 1, "keepalive": True, "rxBytes": 1, "txBytes": 1}
                    ],
                }
            ]
        }
        self.m.fragment("wireguard.json", frag)
        self.expect("wireguard", "handoff", "unknown-peer-name")

    def test_the_name_unknown_is_always_accepted(self):
        frag = {
            "interfaces": [
                {
                    "name": "wg-a",
                    "peers": [
                        {"name": "unknown", "lastHandshakeAgeS": None, "keepalive": False, "rxBytes": 0, "txBytes": 0}
                    ],
                }
            ]
        }
        self.m.fragment("wireguard.json", frag)
        code, lines = self.m.run(self.stub)
        self.assertEqual((code, lines), (0, []))

    def test_an_inventory_client_name_outside_the_inventory_is_refused(self):
        host = {k: v for k, v in self.doc["tern"]["hosts"][0].items() if k != "id"}
        host["clients"] = [
            {"kind": "remote", "window": "first", "via": "wg-tern", "peer": {"name": "stranger", "source": "inventory"}}
        ]
        self.m.fragment("tern-host-a.json", host)
        self.expect("tern.host-a", "handoff", "unknown-peer-name")

    def test_counts_only_refuses_session_names_and_claimed_labels_even_from_a_collector(self):
        self.m.session_names = "counts-only"
        code, lines = self.m.run(self.stub)  # both fragments carry session names
        self.assertEqual(
            sorted(EVENT_RE.fullmatch(x).groups() for x in lines),
            [("handoff", "invalid", "tern.host-a"), ("handoff", "invalid", "tern.host-b")],
        )
        self.stub.requests.clear()
        for host in self.doc["tern"]["hosts"]:
            self.m.fragment(f"tern-{host['id']}.json", {k: v for k, v in host.items() if k not in ("id", "sessions")})
        code, lines = self.m.run(self.stub)  # no session names, but the host-b host still names a claimed device
        self.assertEqual([EVENT_RE.fullmatch(x).groups() for x in lines], [("handoff", "invalid", "tern.host-b")])

    def user_unit(self, name="example-user-unit", state="running"):
        return {
            "id": name,
            "scope": "user",
            "load": "loaded",
            "active": "active",
            "sub": state,
            "result": "success",
            "sinceS": 5,
        }

    def host_fragment(self, host_id, **extra):
        body = {k: v for k, v in next(h for h in self.doc["tern"]["hosts"] if h["id"] == host_id).items() if k != "id"}
        return {**body, **extra}

    def expect_user_units_failure(self, stage: str, reason: str):
        """The unit that reads user units failed: one terminal event, the declared units `unknown`, and no error
        entry in the snapshot (the schema has no section for it); everything else arrives."""
        code, lines = self.m.run(self.stub)
        self.assertEqual(code, 0, lines)
        self.assertEqual([EVENT_RE.fullmatch(x).groups() for x in lines], [(stage, reason, "user-units")])
        body = posted(self.stub)
        self.assertEqual(fmt.validate_body(self.stub.requests[0]["body"]), [])
        self.assertEqual(body["errors"], [])
        user = [u for u in body["services"]["units"] if u["scope"] == "user"]
        self.assertEqual([u["id"] for u in user], ["example-user-unit"])
        self.assertEqual([u["active"] for u in user], ["unknown"])
        self.assertEqual(body["services"]["status"], "ok")
        return body

    def test_a_tern_fragment_cannot_carry_user_units(self):
        self.m.fragment("tern-host-a.json", self.host_fragment("host-a", units=[self.user_unit()]))
        body = self.expect("tern.host-a", "handoff", "invalid")
        # Only that fragment is refused: the other sections and the user units' own rows are intact.
        self.assertEqual([h["id"] for h in body["tern"]["hosts"]], ["host-b"])
        self.assertEqual([u["id"] for u in body["services"]["units"] if u["scope"] == "user"], ["example-user-unit"])
        self.assertEqual([u["active"] for u in body["services"]["units"] if u["scope"] == "user"], ["active"])

    def test_the_user_units_fragment_reports_exactly_the_declared_units(self):
        for units in ([self.user_unit("invented-service")], [self.user_unit(), self.user_unit("another")], []):
            with self.subTest(units=len(units)):
                self.stub.requests.clear()
                self.m.fragment("user-units.json", {"units": units})
                self.expect_user_units_failure("handoff", "invalid")

    def test_a_user_units_fragment_of_another_scope_or_with_other_keys_is_refused(self):
        for bad in (
            {"units": [{**self.user_unit(), "scope": "system"}]},
            {"units": [self.user_unit()], "hosts": []},
            [self.user_unit()],
        ):
            with self.subTest(bad=str(bad)[:40]):
                self.stub.requests.clear()
                self.m.fragment("user-units.json", bad)
                self.expect_user_units_failure("handoff", "invalid")

    def test_a_failed_user_units_unit_is_a_classified_event_and_the_units_are_unknown(self):
        self.m.results = {"fleet-status-user-units.service": "timeout"}
        self.expect_user_units_failure("collect", "timeout")
        self.stub.requests.clear()
        self.m.results = {}
        self.m.fragment("user-units.json", {"error": "unavailable"})
        self.expect_user_units_failure("collect", "unavailable")

    def test_a_user_unit_of_a_stale_fragment_makes_services_stale(self):
        self.m.fragment("user-units.json", {"units": [self.user_unit()]}, age_s=200)
        code, lines = self.m.run(self.stub)
        self.assertEqual((code, lines), (0, []))
        self.assertEqual(posted(self.stub)["services"]["status"], "stale")

    def test_a_label_that_looks_like_an_address_is_refused(self):
        host = self.host_fragment("host-a")
        for where in ("version", "window", "session", "peer"):
            with self.subTest(where):
                self.stub.requests.clear()
                bad = json.loads(json.dumps(host))
                if where == "version":
                    bad["version"] = "192.0.2.1"
                elif where == "window":
                    bad["clients"][0]["window"] = "198.51.100.7"
                elif where == "session":
                    bad["sessions"][0]["name"] = "2001:db8::5"
                else:
                    bad["clients"][0]["peer"] = {"name": "203.0.113.9", "source": "claimed"}
                self.m.fragment("tern-host-a.json", bad)
                self.expect("tern.host-a", "handoff", "invalid")

    def test_a_fragment_rewritten_while_it_is_read_is_refused(self):
        original = os.read
        path = self.m.fragments / "wireguard.json"
        state = {"done": False}

        def rewriting(fd, n):
            data = original(fd, n)
            if not state["done"] and data and os.readlink(f"/proc/self/fd/{fd}") == str(path):
                state["done"] = True
                path.write_bytes(b'{"interfaces": []}' + b" " * 40)
            return data

        os.read = rewriting
        try:
            self.expect("wireguard", "handoff", "invalid")
        finally:
            os.read = original

    def wg_fragment(self, interface="wg-a", peer="peer-1"):
        return {
            "interfaces": [
                {
                    "name": interface,
                    "peers": [{"name": peer, "lastHandshakeAgeS": 3, "keepalive": False, "rxBytes": 1, "txBytes": 2}],
                }
            ]
        }

    def test_an_interface_that_is_not_declared_is_refused(self):
        self.m.fragment("wireguard.json", self.wg_fragment("wg-undeclared"))
        self.expect("wireguard", "handoff", "invalid")

    def test_an_address_shaped_interface_name_is_refused_even_when_declared(self):
        for name in ("2001:db8::5", "192.0.2.7", "see-192.0.2.7."):
            with self.subTest(name):
                self.stub.requests.clear()
                self.m.wireguard_interfaces = ["wg-a", name]
                self.m.fragment("wireguard.json", self.wg_fragment(name))
                self.expect("wireguard", "handoff", "invalid")

    def test_an_address_shaped_peer_name_is_refused_even_when_it_is_in_the_inventory(self):
        self.m.inventory = [*self.m.inventory, "192.0.2.9"]
        self.m.fragment("wireguard.json", self.wg_fragment(peer="192.0.2.9"))
        self.expect("wireguard", "handoff", "invalid")

    def test_an_address_followed_by_punctuation_is_refused_in_every_label(self):
        spellings = ("see 2001:db8::5.", "(192.0.2.7)", "addr=2001:db8::5;", "198.51.100.4,", "x:2001:db8::5!")
        for text in spellings:
            for where in ("session", "window", "peer", "version"):
                with self.subTest(text=text, where=where):
                    self.stub.requests.clear()
                    bad = json.loads(json.dumps(self.host_fragment("host-a")))
                    if where == "session":
                        bad["sessions"][0]["name"] = text
                    elif where == "window":
                        bad["clients"][0]["window"] = text
                    elif where == "peer":
                        bad["clients"][0]["peer"] = {"name": text, "source": "claimed"}
                    else:
                        bad["version"] = text
                    self.m.fragment("tern-host-a.json", bad)
                    self.expect("tern.host-a", "handoff", "invalid")

    def test_a_host_and_a_port_is_refused_in_every_label_whatever_the_host(self):
        for text in ("localhost:443", "db.example.test:8080", "see db:5432.", "(localhost:443)"):
            for where in ("session", "peer"):
                with self.subTest(text=text, where=where):
                    self.stub.requests.clear()
                    bad = json.loads(json.dumps(self.host_fragment("host-a")))
                    if where == "session":
                        bad["sessions"][0]["name"] = text
                    else:
                        bad["clients"][0]["peer"] = {"name": text, "source": "claimed"}
                    self.m.fragment("tern-host-a.json", bad)
                    self.expect("tern.host-a", "handoff", "invalid")

    def test_a_host_and_a_port_is_refused_as_a_tunnel_name_too(self):
        self.m.wireguard_interfaces = ["wg-a", "localhost:443"]
        self.m.fragment("wireguard.json", self.wg_fragment("localhost:443"))
        self.expect("wireguard", "handoff", "invalid")

    def test_a_colon_and_digits_in_another_form_is_accepted(self):
        for text in ("standup 10:30:45 notes", "Note: 443", "key:value", "x:5", "ratio 1:25"):
            with self.subTest(text=text):
                self.stub.requests.clear()
                good = self.host_fragment("host-a")
                good["sessions"][0]["name"] = text
                self.m.fragment("tern-host-a.json", good)
                code, lines = self.m.run(self.stub)
                self.assertEqual((code, lines), (0, []))

    def test_time_like_and_ordinary_labels_are_not_taken_for_addresses(self):
        good = self.host_fragment("host-a")
        good["sessions"][0]["name"] = "standup 10:30:45 notes"
        good["version"] = "4.5.6"
        self.m.fragment("tern-host-a.json", good)
        code, lines = self.m.run(self.stub)
        self.assertEqual((code, lines), (0, []))

    def test_the_transport_reserved_for_later_is_refused(self):
        bad = self.host_fragment("host-a")
        bad["clients"][0]["via"] = "fleet"
        self.m.fragment("tern-host-a.json", bad)
        self.expect("tern.host-a", "handoff", "invalid")

    def test_a_huge_integer_is_malformed_content_not_a_crash(self):
        self.m.fragment("wireguard.json", b'{"interfaces": 1' + b"9" * 5000 + b"}")
        self.expect("wireguard", "handoff", "invalid")

    def test_a_missing_fragment_is_no_output(self):
        (self.m.fragments / "tern-host-b.json").unlink()
        self.expect("tern.host-b", "collect", "no-output")

    def test_a_missing_directory_fails_every_section_with_one_event_each(self):
        self.m.explicit_states = True  # nothing is written: there is no directory
        self.m.fragments.rename(self.root / "elsewhere")
        code, lines = self.m.run(self.stub)
        self.assertEqual(code, 0)
        self.assertEqual(
            sorted(EVENT_RE.fullmatch(x).groups() for x in lines),
            sorted(
                [
                    ("collect", "no-output", "wireguard"),
                    ("collect", "no-output", "tern.host-a"),
                    ("collect", "no-output", "tern.host-b"),
                    ("collect", "no-output", "services"),
                ]
            ),
        )
        self.assertEqual(fmt.validate_body(self.stub.requests[0]["body"]), [])

    def test_the_recorded_result_of_a_collector_unit_classifies_the_failure(self):
        for result, reason in (
            ("timeout", "timeout"),
            ("exit-code", "exit-failure"),
            ("signal", "exit-failure"),
            ("oom-kill", "exit-failure"),
        ):
            with self.subTest(result):
                self.stub.requests.clear()
                self.m.results = {"fleet-status-tern-host-a.service": result}
                body = self.expect("tern.host-a", "collect", reason)
                self.assertEqual([h["id"] for h in body["tern"]["hosts"]], ["host-b"])

    def test_a_system_units_collector_that_failed_is_a_services_failure_of_the_reason_it_wrote(self):
        for reason in ("timeout", "exit-failure", "unavailable"):
            with self.subTest(reason):
                self.stub.requests.clear()
                self.m.fragment("system-units.json", {"error": reason})
                body = self.expect("services", "collect", reason)
                self.assertEqual(body["services"], {"status": "error", "units": []})

    def test_the_system_units_fragment_is_checked_like_any_other(self):
        entry = self.doc["services"]["units"][0]
        for name, bad in {
            "wrong units": {"units": [], "results": {}},
            "missing result": {"units": self.m.system_entries, "results": {}},
            "extra result": {
                "units": self.m.system_entries,
                "results": {**{u: "success" for u in self.m.collector_units()}, "other.service": "success"},
            },
            "free text result": {
                "units": self.m.system_entries,
                "results": {u: "Free Text!" for u in self.m.collector_units()},
            },
            "a user unit": {
                "units": [{**entry, "scope": "user"}, *self.m.system_entries[1:]],
                "results": {u: "success" for u in self.m.collector_units()},
            },
            "another key": {"units": self.m.system_entries, "results": {}, "extra": 1},
        }.items():
            with self.subTest(name):
                self.stub.requests.clear()
                self.m.fragment("system-units.json", bad)
                self.expect("services", "handoff", "invalid")

    def test_a_stale_system_units_fragment_makes_services_stale(self):
        self.m.fragment(
            "system-units.json",
            {"units": self.m.system_entries, "results": {u: "success" for u in self.m.collector_units()}},
            age_s=200,
        )
        code, lines = self.m.run(self.stub)
        self.assertEqual((code, lines), (0, []))
        self.assertEqual(posted(self.stub)["services"]["status"], "stale")

    def test_a_collector_error_marker_is_taken_from_the_fragment(self):
        self.m.fragment("wireguard.json", {"error": "timeout"})
        self.expect("wireguard", "collect", "timeout")
        self.stub.requests.clear()
        self.m.fragment("wireguard.json", {"error": "unavailable"})
        self.expect("wireguard", "collect", "unavailable")
        self.stub.requests.clear()
        self.m.fragment("wireguard.json", {"error": "free text from a failed process"})
        self.expect("wireguard", "handoff", "invalid")


class SenderFailures(unittest.TestCase):
    """Every unsuccessful run emits exactly one classified terminal event, and nothing else."""

    def setUp(self):
        self.tmp = support.tmpdir()
        self.root = Path(self.tmp.name) / "machine"
        self.root.mkdir()
        self.m = harness.Machine(self.root)
        load_machine(self.m, fixture("full-names"))

    def tearDown(self):
        self.tmp.cleanup()

    def one_event(self, lines, stage, reason):
        self.assertEqual([EVENT_RE.fullmatch(x).groups() for x in lines], [(stage, reason, "sender")])

    def test_no_credential(self):
        with support.Stub(Path(self.tmp.name)) as stub:
            code, lines = self.m.run(stub, credentials=False)
            self.assertEqual(code, 1)
            self.one_event(lines, "sign", "key-missing")
            self.assertEqual(stub.requests, [])

    def test_an_empty_key_file(self):
        (self.m.credentials / "signing-key").write_bytes(b"")
        with support.Stub(Path(self.tmp.name)) as stub:
            code, lines = self.m.run(stub)
            self.assertEqual(code, 1)
            self.one_event(lines, "sign", "key-missing")

    def test_a_credential_directory_without_the_key_file_is_key_missing_not_key_invalid(self):
        (self.m.credentials / "signing-key").unlink()
        self.assertTrue(self.m.credentials.is_dir())
        with support.Stub(Path(self.tmp.name)) as stub:
            code, lines = self.m.run(stub)
            self.assertEqual(code, 1)
            self.one_event(lines, "sign", "key-missing")
            self.assertEqual(stub.requests, [])

    def test_a_key_that_is_not_a_key(self):
        (self.m.credentials / "signing-key").write_bytes(b"this is not a key\n")
        with support.Stub(Path(self.tmp.name)) as stub:
            code, lines = self.m.run(stub)
            self.assertEqual(code, 1)
            self.one_event(lines, "sign", "key-invalid")
            self.assertEqual(stub.requests, [])

    def test_a_key_of_another_algorithm_is_still_a_signature_but_the_pem_of_garbage_is_invalid(self):
        (self.m.credentials / "signing-key").write_text(
            "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n"
        )
        with support.Stub(Path(self.tmp.name)) as stub:
            code, lines = self.m.run(stub)
            self.assertEqual(code, 1)
            self.one_event(lines, "sign", "key-invalid")

    def test_a_server_that_is_not_there(self):
        with support.Stub(Path(self.tmp.name)) as stub:
            stub.server.server_close()
            code, lines = self.m.run(stub)
        self.assertEqual(code, 1)
        self.one_event(lines, "send", "network")

    def test_a_server_that_does_not_answer_in_time(self):
        old = sender.SEND_TIMEOUT_S
        sender.SEND_TIMEOUT_S = 1
        try:
            with support.Stub(Path(self.tmp.name), delay_s=2) as stub:
                code, lines = self.m.run(stub)
        finally:
            sender.SEND_TIMEOUT_S = old
        self.assertEqual(code, 1)
        self.one_event(lines, "send", "timeout")

    def test_a_redirect_is_not_followed(self):
        with support.Stub(Path(self.tmp.name)) as target:
            with support.Stub(status=302, location=target.url) as stub:
                code, lines = self.m.run(stub)
                self.assertEqual(len(stub.requests), 1)
            self.assertEqual(target.requests, [])
        self.assertEqual(code, 1)
        self.one_event(lines, "send", "redirect")

    def test_a_refusal_by_the_site(self):
        for status in (401, 409, 422, 429, 500):
            with self.subTest(status), support.Stub(Path(self.tmp.name), status=status) as stub:
                code, lines = self.m.run(stub)
                self.assertEqual(code, 1)
                self.one_event(lines, "send", "rejected")
                self.assertEqual(len(stub.requests), 1)  # no retry inside one run

    def test_a_plain_http_endpoint_is_never_used(self):
        self.m.endpoint = "http://localhost:1/x"
        code, lines = self.m.run(None)
        self.assertEqual(code, 1)
        self.one_event(lines, "send", "network")

    def test_a_section_failure_and_a_sender_failure_are_two_events_one_each(self):
        self.m.fragment("wireguard.json", b"{")
        (self.m.credentials / "signing-key").write_bytes(b"nope")
        with support.Stub(Path(self.tmp.name)) as stub:
            code, lines = self.m.run(stub)
        self.assertEqual(code, 1)
        self.assertEqual(
            [EVENT_RE.fullmatch(x).groups() for x in lines],
            [("handoff", "invalid", "wireguard"), ("sign", "key-invalid", "sender")],
        )

    def test_a_defect_of_the_sender_is_one_classified_event_too(self):
        original = sender.assemble

        async def broken(*a, **k):
            raise RuntimeError("secret detail that must not be logged")

        sender.assemble = broken
        try:
            code, lines = self.m.run(None)
        finally:
            sender.assemble = original
        self.assertEqual(code, 1)
        self.one_event(lines, "handoff", "invalid")
        self.assertNotIn("secret", "".join(lines))

    def test_a_successful_run_is_silent(self):
        with support.Stub(Path(self.tmp.name)) as stub:
            self.assertEqual(self.m.run(stub), (0, []))


class Events(unittest.TestCase):
    def test_one_event_per_section_from_the_closed_lists(self):
        out: list[str] = []
        events = TerminalEvents(out.append)
        self.assertTrue(events.emit("collect", "timeout", "wireguard"))
        self.assertFalse(events.emit("collect", "unavailable", "wireguard"))
        self.assertTrue(events.emit("send", "network", "sender"))
        self.assertFalse(events.emit("sign", "key-missing", "sender"))
        self.assertEqual(
            out,
            [
                "evt=fleet.collector.terminal stage=collect reason=timeout section=wireguard",
                "evt=fleet.collector.terminal stage=send reason=network section=sender",
            ],
        )
        self.assertEqual((events.count, events.refused), (2, 2))

    def test_anything_outside_the_lists_is_refused_before_it_is_written(self):
        out: list[str] = []
        events = TerminalEvents(out.append)
        for args in (
            ("collect", "oversize", "wireguard"),
            ("nowhere", "timeout", "wireguard"),
            ("collect", "timeout", "a b"),
            ("collect", "timeout", "tern.Upper"),
            ("send", "free text", "sender"),
        ):
            with self.assertRaises(ValueError):
                events.emit(*args)
        self.assertEqual(out, [])

    def test_the_lists_in_the_module_are_the_lists_of_the_specification(self):
        self.assertEqual(
            fmt.STAGES,
            {
                "collect": ("unavailable", "timeout", "exit-failure", "no-output"),
                "handoff": ("oversize", "not-regular-file", "invalid", "unknown-peer-name"),
                "sign": ("key-missing", "key-invalid"),
                "send": ("network", "timeout", "redirect", "rejected"),
            },
        )


class SignatureVectors(unittest.TestCase):
    """The signed bytes are the bytes of the published signature vectors; signatures are checked with the public half."""

    vectors = json.loads((support.ROOT / "vectors" / "socle-ingest-v1.json").read_text(encoding="utf-8"))

    def test_the_file_is_the_recorded_copy_and_says_it_is_test_material(self):
        import hashlib

        digest = hashlib.sha256((support.ROOT / "vectors" / "socle-ingest-v1.json").read_bytes()).hexdigest()
        recorded = (support.ROOT / "vectors" / "SHA256SUMS").read_text().split()
        self.assertEqual(recorded, [digest, "vectors/socle-ingest-v1.json"])
        self.assertTrue(self.vectors["notice"].startswith("TEST MATERIAL"))
        self.assertNotIn("private", {k.lower() for k in self.vectors if k != "notice"} - {"signedbytes"})

    def test_signed_bytes_match_every_case(self):
        for case in self.vectors["cases"]:
            with self.subTest(case["name"]):
                body = base64.b64decode(case["bodyBase64"])
                built = signing.signed_bytes(case["audience"], case["keyId"], int(case["timestamp"]), body)
                if case["name"] in ("timestamp written with a leading zero", "signed under another format identifier"):
                    continue  # those cases are about what a verifier refuses, not about what the sender writes
                self.assertEqual(base64.b64encode(built).decode(), case["signedBytesBase64"])

    def test_signatures_verify_with_the_public_half_exactly_as_the_vectors_say(self):
        with support.tmpdir() as d:
            directory = Path(d)
            public = support.public_pem_from_raw(self.vectors["publicKeyBase64"], directory, "vectors-public.der")
            other = support.public_pem_from_raw(self.vectors["otherPublicKeyBase64"], directory, "vectors-other.der")
            for case in self.vectors["cases"]:
                with self.subTest(case["name"]):
                    message = base64.b64decode(case["signedBytesBase64"])
                    signature = base64.b64decode(case["signatureBase64"])
                    if case["name"] == "signed by another key":
                        self.assertTrue(support.verify(other, message, signature, directory, der=True))
                    if case["name"] == "signed under another format identifier":
                        covered = base64.b64decode(case["signatureCoversBytesBase64"])
                        self.assertTrue(support.verify(public, covered, signature, directory, der=True))
                    self.assertEqual(
                        support.verify(public, message, signature, directory, der=True), case["expect"] == "valid"
                    )

    def test_a_signature_made_by_the_sender_verifies_over_the_vector_construction(self):
        import asyncio

        with support.tmpdir() as d:
            directory = Path(d)
            private, public = support.make_key(directory)
            for case in self.vectors["cases"]:
                if case["expect"] != "valid":
                    continue
                with self.subTest(case["name"]):
                    message = base64.b64decode(case["signedBytesBase64"])
                    signature = asyncio.run(signing.sign(support.OPENSSL, str(private), message))
                    self.assertEqual(len(signature), 64)
                    self.assertTrue(support.verify(public, message, signature, directory))
                    self.assertFalse(support.verify(public, message + b"\n", signature, directory))
                    # Ed25519 is deterministic: the same key and message give the same signature.
                    self.assertEqual(signature, asyncio.run(signing.sign(support.OPENSSL, str(private), message)))


class Leaks(unittest.TestCase):
    """The posted body, from collectors to sender, carries names and labels and nothing else."""


if __name__ == "__main__":
    unittest.main()
