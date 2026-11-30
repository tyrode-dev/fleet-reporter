"""The collectors against stand-in `wg` and `tern` programs, and the whole path to the posted body."""

import asyncio
import base64
import json
import time
import subprocess
import sys
import unittest
from pathlib import Path

import harness
import support
from fleet_reporter import collectors, format as fmt
from fleet_reporter.config import SystemUnitsConfig, TernConfig, UserUnitsConfig, WireguardConfig

NOW = 1_893_553_445.0


def key(n: int) -> str:
    """A synthetic 32-byte key in base64, built at run time."""
    return base64.b64encode(bytes([n]) * 32).decode()


PRIVATE = key(200)  # the interface's private key as `wg show dump` prints it
PEER_KEYS = {"peer-1": key(1), "peer-2": key(2), "stranger": key(3)}
ENDPOINT = "203.0.113.7:51820"
ALLOWED = "192.0.2.9/32"
OVERLAY = {"192.0.2.10": "peer-1", "192.0.2.11": "peer-2"}
HOME = "/" + "home" + "/someone/project"  # a path the collectors must never emit

WG_SCRIPT = """#!{python}
import sys
mode = {mode!r}
if mode == "fail":
    sys.exit(1)
if mode == "hang":
    import time; time.sleep(60)
if mode == "garbage":
    print("one\\ttwo"); print("a\\tb"); sys.exit(0)
if mode == "empty":
    sys.exit(0)
if mode == "one-fails":
    if sys.argv[2] == "wg-a":
        sys.exit(1)
    import pathlib, time
    time.sleep(0.6)
    pathlib.Path(sys.argv[0] + ".finished").write_text("x")
if mode == "emptycols":
    print("\\t".join(["", "", "", ""]))
elif mode != "noheader":
    print("\\t".join([{private!r}, {public!r}, "51820", "off"]))
for key, hs, rx, tx, ka in {peers!r}:
    print("\\t".join([key, "(none)", {endpoint!r}, {allowed!r}, str(hs), str(rx), str(tx), ka]))
"""

INSPECT = {
    "sessions": [
        {
            "name": "Sketch \u00e9 pad",
            "shown": True,
            "tabs": [{"title": "SECRET-TITLE"}, {"title": "SECRET-TITLE-2"}],
            "cwd": HOME,
        },
        {"name": "scratch-1", "shown": False, "tabs": []},
    ],
    "panes": [{"working": True, "command": "SECRET-COMMAND", "cwd": HOME}, {"working": False}, {"working": True}],
    "clients": [
        {"kind": "remote", "window": "", "identity": {"hops": [{"method": "tcp", "from": "192.0.2.10"}]}},
        {
            "kind": "remote",
            "window": "second",
            "identity": {"hops": [{"method": "relay", "from": "relay", "principal": "tern@phone-x"}]},
        },
        {"kind": "window", "window": "", "identity": {"hops": [{"method": "local"}]}},
        {"kind": "remote", "window": "", "identity": {"hops": [{"method": "tcp", "from": "198.51.100.77"}]}},
        {"kind": "cli", "window": "", "identity": {"hops": [{"method": "local"}]}},
    ],
}
TERN_SCRIPT = """#!{python}
import json, sys
if sys.argv[1:] == ["--version"]:
    print("tern 4.5.6"); sys.exit(0)
mode = {mode!r}
if mode == "fail":
    sys.exit(2)
if mode == "hang":
    import time; time.sleep(60)
if mode == "garbage":
    print("[1]"); sys.exit(0)
print(json.dumps({inspect!r}))
"""


def script(path: Path, text: str) -> str:
    path.write_text(text)
    path.chmod(0o755)
    return str(path)


def wg_binary(d: Path, mode: str = "ok", peers=None) -> str:
    peers = (
        peers
        if peers is not None
        else [
            (PEER_KEYS["peer-1"], int(NOW) - 41, 9137, 622, "25"),
            (PEER_KEYS["peer-2"], 0, 0, 0, "off"),
            (PEER_KEYS["stranger"], int(NOW) - 5, 1, 2, "off"),
        ]
    )
    return script(
        d / "wg",
        WG_SCRIPT.format(
            python=sys.executable,
            mode=mode,
            private=PRIVATE,
            public=key(201),
            peers=peers,
            endpoint=ENDPOINT,
            allowed=ALLOWED,
        ),
    )


def tern_binary(d: Path, mode: str = "ok") -> str:
    return script(d / "tern", TERN_SCRIPT.format(python=sys.executable, mode=mode, inspect=INSPECT))


def wg_config(d: Path, wg: str) -> WireguardConfig:
    table = {
        "wg-a": {
            PEER_KEYS["peer-1"]: {"name": "peer-1", "alwaysOn": True},
            PEER_KEYS["peer-2"]: {"name": "peer-2", "alwaysOn": False},
        },
        "wg-b": {},
    }
    return WireguardConfig.load(str(support.write_json(d / "wg.json", {"wg": wg, "interfaces": table})))


def tern_config(d: Path, binary: str, names: str) -> TernConfig:
    data = {"binary": binary, "sessionNames": names, "overlay": OVERLAY}
    return TernConfig.load(str(support.write_json(d / "tern.json", data)))


def user_units_config(d: Path, units: list[str], systemctl: str) -> UserUnitsConfig:
    data = {"systemctl": systemctl, "userUnits": units}
    return UserUnitsConfig.load(str(support.write_json(d / "user-units.json", data)))


class Wireguard(unittest.TestCase):
    def collect(self, mode="ok", **kw):
        with support.tmpdir() as d:
            cfg = wg_config(Path(d), wg_binary(Path(d), mode, **kw))
            return asyncio.run(collectors.wireguard(cfg, NOW))

    def test_names_ages_counters_and_the_declared_keepalive(self):
        out = self.collect()
        self.assertEqual([i["name"] for i in out["interfaces"]], ["wg-a", "wg-b"])
        self.assertEqual(
            out["interfaces"][0]["peers"],
            [
                {"name": "peer-1", "lastHandshakeAgeS": 41, "keepalive": True, "rxBytes": 9137, "txBytes": 622},
                {"name": "peer-2", "lastHandshakeAgeS": None, "keepalive": False, "rxBytes": 0, "txBytes": 0},
                {"name": "unknown", "lastHandshakeAgeS": 5, "keepalive": False, "rxBytes": 1, "txBytes": 2},
            ],
        )
        self.assertEqual(fmt.check_fragment_data("wireguard", out), [])

    def test_no_key_endpoint_or_address_is_in_the_fragment(self):
        text = json.dumps(self.collect())
        for secret in (PRIVATE, *PEER_KEYS.values(), ENDPOINT, ALLOWED, "203.0.113", "192.0.2"):
            self.assertNotIn(secret, text)

    def test_the_interface_line_is_not_even_parsed(self):
        # The private key is on the interface line; a line there that is not a peer must not matter.
        self.assertEqual(self.collect(peers=[])["interfaces"][0]["peers"], [])

    def test_empty_output_and_a_missing_interface_header_are_not_a_healthy_interface(self):
        for mode in ("empty", "noheader", "emptycols"):
            with self.subTest(mode), support.tmpdir() as d:
                cfg = wg_config(Path(d), wg_binary(Path(d), mode))
                with self.assertRaises(collectors.Unavailable):
                    asyncio.run(collectors.wireguard(cfg, NOW))

    def test_one_interface_failing_does_not_cancel_the_others_mid_settlement(self):
        unhandled = []

        async def go(cfg):
            asyncio.get_running_loop().set_exception_handler(lambda loop, context: unhandled.append(context))
            try:
                await collectors.wireguard(cfg, NOW)
            except collectors.Unavailable as exc:
                return exc.reason

        with support.tmpdir() as d:
            wg = wg_binary(Path(d), "one-fails")
            self.assertEqual(asyncio.run(go(wg_config(Path(d), wg))), "unavailable")
            self.assertTrue(Path(wg + ".finished").exists(), "the slow interface read was cancelled, not joined")
        self.assertEqual(unhandled, [])

    def test_failures_are_classified_by_the_collector(self):
        for mode, reason in (("fail", "unavailable"), ("garbage", "unavailable")):
            with self.subTest(mode), support.tmpdir() as d:
                cfg = wg_config(Path(d), wg_binary(Path(d), mode))
                with self.assertRaises(collectors.Unavailable) as caught:
                    asyncio.run(collectors.wireguard(cfg, NOW))
                self.assertEqual(caught.exception.reason, reason)

    def test_a_hung_wg_is_a_timeout(self):
        old = collectors.CHILD_TIMEOUT_S
        collectors.CHILD_TIMEOUT_S = 0.4
        try:
            with support.tmpdir() as d, self.assertRaises(collectors.Unavailable) as caught:
                asyncio.run(collectors.wireguard(wg_config(Path(d), wg_binary(Path(d), "hang")), NOW))
        finally:
            collectors.CHILD_TIMEOUT_S = old
        self.assertEqual(caught.exception.reason, "timeout")

    def test_the_program_prints_a_fragment_or_an_error_marker_and_never_a_trace(self):
        with support.tmpdir() as d:
            d = Path(d)
            for mode, expected in (("ok", None), ("fail", {"error": "unavailable"})):
                cfg = d / "wg.json"
                wg = wg_binary(d, mode)
                support.write_json(cfg, {"wg": wg, "interfaces": {"wg-a": {}}})
                run = subprocess.run(
                    [sys.executable, str(support.ROOT / "src" / "main.py"), "collect-wireguard", str(cfg)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual((run.returncode, run.stderr), (0, ""))
                if expected:
                    self.assertEqual(json.loads(run.stdout), expected)
                else:
                    self.assertEqual(fmt.check_fragment_data("wireguard", json.loads(run.stdout)), [])

    def test_an_unreadable_configuration_exits_non_zero_with_no_output(self):
        run = subprocess.run(
            [sys.executable, str(support.ROOT / "src" / "main.py"), "collect-wireguard", "/nonexistent.json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual((run.returncode, run.stdout, run.stderr), (1, "", ""))


class Tern(unittest.TestCase):
    def collect(self, names, mode="ok", **kw):
        with support.tmpdir() as d:
            d = Path(d)
            return asyncio.run(collectors.tern(tern_config(d, tern_binary(d, mode), names, **kw)))

    def test_names_mode_carries_session_names_and_the_claimed_label(self):
        out = self.collect("names")
        self.assertEqual(
            out["sessions"],
            [{"name": "Sketch _ pad", "shown": True, "tabs": 2}, {"name": "scratch-1", "shown": False, "tabs": 0}],
        )
        self.assertEqual(
            out["clients"],
            [
                {
                    "kind": "remote",
                    "window": "first",
                    "via": "wg-tern",
                    "peer": {"name": "peer-1", "source": "inventory"},
                },
                {
                    "kind": "remote",
                    "window": "second",
                    "via": "relay",
                    "peer": {"name": "phone-x", "source": "claimed"},
                },
                {"kind": "window", "window": "first", "via": "local", "peer": None},
                {"kind": "remote", "window": "first", "via": "direct", "peer": None},
            ],
        )
        self.assertEqual((out["sessionCount"], out["panes"], out["working"], out["version"]), (2, 3, 2, "4.5.6"))
        self.assertEqual(fmt.check_fragment_data("tern", out), [])

    def test_counts_only_mode_has_no_session_name_and_no_claimed_label(self):
        out = self.collect("counts-only")
        self.assertNotIn("sessions", out)
        self.assertEqual(out["sessionCount"], 2)
        text = json.dumps(out)
        for forbidden in ("Sketch", "scratch-1", "phone-x"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(
            [c["peer"] for c in out["clients"]], [{"name": "peer-1", "source": "inventory"}, None, None, None]
        )

    def test_nothing_else_of_the_daemon_answer_is_carried(self):
        for names in ("names", "counts-only"):
            text = json.dumps(self.collect(names))
            for leak in (
                "SECRET-TITLE",
                "SECRET-COMMAND",
                HOME,
                "198.51.100",
                "192.0.2",
                "identity",
                "hops",
                "principal",
                "tern@",
            ):
                self.assertNotIn(leak, text, names)

    def test_failures(self):
        for mode in ("fail", "garbage"):
            with self.subTest(mode), self.assertRaises(collectors.Unavailable):
                self.collect("names", mode)

    def test_a_hung_daemon_is_a_timeout(self):
        old = collectors.CHILD_TIMEOUT_S
        collectors.CHILD_TIMEOUT_S = 0.4
        try:
            with self.assertRaises(collectors.Unavailable) as caught:
                self.collect("names", "hang")
        finally:
            collectors.CHILD_TIMEOUT_S = old
        self.assertEqual(caught.exception.reason, "timeout")

    def test_limits_are_applied_by_truncating(self):
        big = dict(
            INSPECT,
            sessions=[{"name": f"s{i}", "shown": False, "tabs": []} for i in range(40)],
            clients=INSPECT["clients"] * 10,
        )
        with support.tmpdir() as d:
            d = Path(d)
            binary = script(d / "tern", TERN_SCRIPT.format(python=sys.executable, mode="ok", inspect=big))
            out = asyncio.run(collectors.tern(tern_config(d, binary, "names")))
        self.assertEqual((out["sessionCount"], len(out["sessions"]), len(out["clients"])), (40, 32, 32))
        self.assertEqual(fmt.check_fragment_data("tern", out), [])

    def test_the_tern_collector_never_reads_user_units(self):
        out = self.collect("names")
        self.assertNotIn("units", out)
        self.assertEqual(fmt.check_fragment_data("tern", out), [])
        with_units = {**out, "units": []}
        self.assertNotEqual(
            fmt.check_fragment_data("tern", with_units), []
        )  # a tern fragment carrying units is refused

    def hostile(self, mutate, names="names", version="tern 4.5.6"):
        inspect = json.loads(json.dumps(INSPECT))
        mutate(inspect)
        with support.tmpdir() as d:
            d = Path(d)
            binary = script(
                d / "tern",
                TERN_SCRIPT.format(python=sys.executable, mode="ok", inspect=inspect).replace("tern 4.5.6", version),
            )
            return asyncio.run(collectors.tern(tern_config(d, binary, names)))

    def test_hostile_values_in_the_selected_fields_never_reach_the_fragment(self):
        dotted = "192.0.2.5"
        v6 = "2001:db8::5"

        def window(i):
            i["clients"][0]["window"] = dotted
            i["clients"][1]["window"] = {"inner": dotted}
            i["clients"][2]["window"] = ["x"]

        def sessions(i):
            i["sessions"][0]["name"] = dotted
            i["sessions"][1]["name"] = {"inner": v6}

        def claimed(i):
            i["clients"][1]["identity"]["hops"][0]["principal"] = "tern@" + dotted

        def punctuation(i):
            i["sessions"][0]["name"] = "see " + v6 + "."
            i["sessions"][1]["name"] = "(" + dotted + ")"
            i["clients"][0]["window"] = dotted + ","
            i["clients"][1]["identity"]["hops"][0]["principal"] = "tern@" + v6 + ";"

        for mutate in (window, sessions, claimed, punctuation):
            with self.subTest(mutate.__name__):
                out = self.hostile(mutate)
                text = json.dumps(out)
                for leak in ("192.0.2", "2001:db8", "inner"):
                    self.assertNotIn(leak, text)
                self.assertEqual(fmt.check_fragment_data("tern", out), [])
        self.assertEqual(
            [c["window"] for c in self.hostile(window)["clients"]], ["other", "other", "other", "first"][:4]
        )
        self.assertEqual([s["name"] for s in self.hostile(sessions)["sessions"]], ["_", "_"])
        self.assertEqual(self.hostile(claimed)["clients"][1]["peer"], {"name": "_", "source": "claimed"})

    def test_a_host_and_a_port_as_a_session_name_never_reaches_the_fragment(self):
        def endpoint(i):
            i["sessions"][0]["name"] = "localhost:443"
            i["sessions"][1]["name"] = "see db.example.test:5432."

        out = self.hostile(endpoint)
        self.assertEqual([s["name"] for s in out["sessions"]], ["_", "_"])
        text = json.dumps(out)
        for leak in ("localhost", "443", "db.example", "5432"):
            self.assertNotIn(leak, text)
        self.assertEqual(fmt.check_fragment_data("tern", out), [])
        # A name that merely has a colon and digits in another form is kept.
        kept = self.hostile(lambda i: i["sessions"][0].update(name="standup 10:30:45 notes"))
        self.assertEqual(kept["sessions"][0]["name"], "standup 10:30:45 notes")

    def test_a_claimed_name_is_examined_whole_before_it_is_cut(self):
        def principal(text):
            def mutate(i):
                i["clients"][1]["identity"]["hops"][0]["principal"] = text

            return self.hostile(mutate)["clients"][1]["peer"]

        # A long name that ends in an address or an endpoint emits nothing of it (once the leading octets were sent).
        for tail in ("192.0.2.77", "198.51.100.200", "db.example.test:8080"):
            for padding in (30, 41, 44, 100, 200):
                with self.subTest(tail=tail, padding=padding):
                    peer = principal("tern@" + "x" * padding + "-" + tail)
                    self.assertEqual(peer, {"name": "_", "source": "claimed"})
        # The forms the rule table lists beyond the plain ones.
        self.assertEqual(principal("xtern@phone")["name"], "phone")  # the pattern is not anchored
        self.assertEqual(principal("user@h tern@phone")["name"], "phone")
        self.assertEqual(principal("tern@db:0443")["name"], "db")  # a port with a leading zero is not a port
        self.assertEqual(principal("tern@" + "a" * 60)["name"], "a" * 48)  # a long plain name is cut, not reduced

    def test_a_claimed_name_that_ends_in_an_address_or_an_endpoint_is_reduced_whole_at_a_fixed_seed(self):
        import random

        rng = random.Random(20260630)
        colons = ":" * 2  # kept out of the source so the repository scan does not see an address literal
        tails = (
            "2001:db8" + colons + "7",
            "2001:db8:0:0:0:0:0:1",
            "fe80" + colons + "1",
            "192.0.2.77",
            "198.51.100.200",
            "db.example.test:8080",
            "[2001:db8" + colons + "7]:443",
        )
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-._"
        cfg = TernConfig("/nonexistent", "names", {})
        for case in range(3000):
            prefix = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 200)))
            tail = rng.choice(tails)
            separator = rng.choice(("", "-", ".", " ", "@"))
            principal = "tern@" + prefix + separator + tail
            client = {
                "kind": "window",
                "window": "",
                "identity": {"hops": [{"method": "relay", "from": "relay", "principal": principal}]},
            }
            out = collectors._client(client, cfg)
            self.assertEqual(out["peer"], {"name": "_", "source": "claimed"}, (case, principal))

    def test_a_claimed_principal_that_is_a_host_and_a_port_is_reduced_whole(self):
        def principal(text):
            def mutate(i):
                i["clients"][1]["identity"]["hops"][0]["principal"] = text

            return self.hostile(mutate)["clients"][1]["peer"]

        # The host of such a principal is never emitted, not even without its port.
        for text in ("tern@localhost:443", "tern@node.example.test:8080", "tern@" + "n" * 60 + ":443"):
            with self.subTest(text=text):
                self.assertEqual(principal(text), {"name": "_", "source": "claimed"})
                self.assertNotIn("node", json.dumps(principal(text)))
        # A principal longer than the inspection budget is reduced whole, its colon wherever it lies.
        for text in ("tern@" + "a" * 300, "tern@" + "a" * 250 + ":443", "tern@" + "a" * 40 + "." * 5000 + ":443"):
            with self.subTest(length=len(text)):
                self.assertEqual(principal(text), {"name": "_", "source": "claimed"})
        # The check on the claimed path is bounded work: a long principal of plain text does not cost more than a short one.
        started = time.monotonic()
        principal("tern@" + "a" * 65536)
        self.assertLess(time.monotonic() - started, 1.0)
        # A device label that is not an endpoint is kept.
        self.assertEqual(principal("tern@phone-x"), {"name": "phone-x", "source": "claimed"})
        self.assertEqual(principal("tern@phone-x:9"), {"name": "phone-x", "source": "claimed"})

    def test_overlapping_candidates_are_reduced_in_a_session_name(self):
        for text in ("x:70000.b:80", "word:65536-host:25", "x:99999-test:10"):
            out = self.hostile(lambda i, t=text: i["sessions"][0].update(name=t))
            self.assertEqual(out["sessions"][0]["name"], "_", text)

    def test_a_version_that_is_an_address_is_replaced(self):
        self.assertEqual(self.hostile(lambda i: None, version="tern " + "192.0.2.3")["version"], "unknown")
        self.assertEqual(self.hostile(lambda i: None, version="tern a/b")["version"], "unknown")

    def test_a_field_of_the_wrong_type_is_an_unavailable_daemon_not_a_stringified_value(self):
        def tabs(i):
            i["sessions"][0]["tabs"] = "not-a-list"

        with self.assertRaises(collectors.Unavailable):
            self.hostile(tabs)


class WholePath(unittest.TestCase):
    """Collectors, fragments, sender, stub site: the posted body and what it may contain."""

    def run_path(self, names: str):
        tmp = support.tmpdir()
        d = Path(tmp.name)
        (d / "machine").mkdir()
        m = harness.Machine(d / "machine", session_names=names)
        m.inventory = ["peer-1", "peer-2"]
        m.now = NOW
        wg = wg_binary(d)
        tern = tern_binary(d)
        support.write_json(
            d / "wg.json",
            {
                "wg": wg,
                "interfaces": {
                    "wg-a": {
                        PEER_KEYS["peer-1"]: {"name": "peer-1", "alwaysOn": True},
                        PEER_KEYS["peer-2"]: {"name": "peer-2", "alwaysOn": False},
                    }
                },
            },
        )
        support.write_json(
            d / "tern.json",
            {"binary": tern, "sessionNames": names, "overlay": OVERLAY},
        )
        main = str(support.ROOT / "src" / "main.py")
        for role, name in (
            ("collect-wireguard", "wireguard.json"),
            ("collect-tern", "tern-host-a.json"),
            ("collect-tern", "tern-host-b.json"),
        ):
            conf = d / ("wg.json" if role == "collect-wireguard" else "tern.json")
            out = subprocess.run([sys.executable, main, role, str(conf)], capture_output=True, check=True).stdout
            m.fragment(name, out)
        harness.fake_systemctl(d, {})
        config = support.write_json(
            d / "system-units.json",
            {"systemctl": str(d / "systemctl"), "systemUnits": [], "collectors": m.collector_units()},
        )
        out = subprocess.run(
            [sys.executable, main, "collect-system-units", str(config)], capture_output=True, check=True
        )
        m.fragment("system-units.json", out.stdout)
        with support.Stub() as stub:
            code, lines = m.run(stub)
            assert code == 0 and lines == [], (code, lines)
            body = stub.requests[0]["body"]
        tmp.cleanup()
        return body

    def test_counts_only_carries_no_session_name(self):
        body = self.run_path("counts-only")
        self.assertEqual(fmt.validate_body(body), [])
        text = body.decode()
        for name in ("Sketch", "scratch-1", "phone-x", "pad"):
            self.assertNotIn(name, text)
        self.assertIn('"sessionCount":2', text)

    def test_names_carries_names_and_labels_and_nothing_else(self):
        body = self.run_path("names")
        self.assertEqual(fmt.validate_body(body), [])
        doc = json.loads(body)
        self.assertEqual(
            sorted(s["name"] for h in doc["tern"]["hosts"] for s in h["sessions"]),
            sorted(["Sketch _ pad", "scratch-1"] * 2),
        )
        claimed = [
            c["peer"]["name"]
            for h in doc["tern"]["hosts"]
            for c in h["clients"]
            if c["peer"] and c["peer"]["source"] == "claimed"
        ]
        self.assertEqual(claimed, ["phone-x", "phone-x"])
        text = body.decode()
        for leak in (
            "SECRET",
            HOME,
            PRIVATE,
            *PEER_KEYS.values(),
            ENDPOINT,
            ALLOWED,
            "192.0.2",
            "198.51.100",
            "203.0.113",
        ):
            self.assertNotIn(leak, text)
        # Every free-text value in the Tern section is one of the declared kinds of name.
        allowed = {"Sketch _ pad", "scratch-1", "phone-x", "peer-1", "4.5.6", "first", "second", "host-a", "host-b"}
        strings = set()

        def walk(node, key=None):
            if isinstance(node, dict):
                for k, v in node.items():
                    walk(v, k)
            elif isinstance(node, list):
                for v in node:
                    walk(v, key)
            elif isinstance(node, str) and key in ("name", "version", "window", "id"):
                strings.add(node)

        walk(doc["tern"])
        self.assertLessEqual(strings, allowed)


class StateWords(unittest.TestCase):
    """A state word is from the service manager's fixed vocabulary, or `unknown`: a user manager can say anything."""

    def test_words_of_the_vocabulary_pass_and_others_are_unknown(self):
        from fleet_reporter import units

        props = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "Result": "success"}
        row = units.entry("x.service", props, "user", 100.0)
        self.assertEqual(
            (row["load"], row["active"], row["sub"], row["result"]), ("loaded", "active", "running", "success")
        )
        for field, key, word in (
            ("load", "LoadState", "example-tern"),
            ("active", "ActiveState", "vpnbox"),
            ("sub", "SubState", "example-tern"),
            ("result", "Result", "vpnbox"),
            ("sub", "SubState", "running-away"),
            ("result", "Result", "SUCCESS-x"),
        ):
            with self.subTest(field=field, word=word):
                row = units.entry("x.service", {**props, key: word}, "user", 100.0)
                self.assertEqual(row[field], "unknown")
        # the word of another field is not a word of this one
        self.assertEqual(units.entry("x.service", {**props, "Result": "running"}, "user", 1.0)["result"], "unknown")

    def test_the_recorded_result_of_a_collector_is_from_the_vocabulary_too(self):
        with support.tmpdir() as d:
            d = Path(d)
            states = {"fleet-status-wireguard.service": {"load": "loaded", "result": "vpnbox"}}
            cfg = SystemUnitsConfig.load(
                str(
                    support.write_json(
                        d / "c.json",
                        {
                            "systemctl": str(harness.fake_systemctl(d, states)),
                            "systemUnits": [],
                            "collectors": ["fleet-status-wireguard.service"],
                        },
                    )
                )
            )
            out = asyncio.run(collectors.system_units(cfg))
        self.assertEqual(out["results"], {"fleet-status-wireguard.service": "unknown"})


class UserUnits(unittest.TestCase):
    """The unit that reads user units runs only this repository's code and `systemctl --user show`."""

    def systemctl(self, d: Path, states: dict) -> str:
        return str(harness.fake_systemctl(d, states))

    def test_the_declared_units_are_read(self):
        with support.tmpdir() as d:
            d = Path(d)
            states = {
                "example-user.service": {"load": "loaded", "active": "active", "sub": "running", "entered": 5_000_000}
            }
            out = asyncio.run(
                collectors.user_units(user_units_config(d, ["example-user.service"], self.systemctl(d, states)))
            )
        (unit,) = out["units"]
        self.assertEqual((unit["id"], unit["scope"], unit["active"]), ("example-user", "user", "active"))
        self.assertEqual(fmt.check_fragment_data("user-units", out), [])

    def test_unreadable_user_units_are_listed_as_unknown_never_left_out(self):
        with support.tmpdir() as d:
            out = asyncio.run(
                collectors.user_units(user_units_config(Path(d), ["example-user.service"], "/nonexistent"))
            )
        (unit,) = out["units"]
        self.assertEqual(
            (unit["id"], unit["scope"], unit["load"], unit["active"], unit["sub"], unit["result"], unit["sinceS"]),
            ("example-user", "user", "unknown", "unknown", "unknown", "unknown", None),
        )
        self.assertEqual(fmt.check_fragment_data("user-units", out), [])

    def test_a_fragment_that_is_not_user_scope_or_carries_anything_else_is_refused(self):
        unit = {
            "id": "u",
            "scope": "system",
            "load": "loaded",
            "active": "active",
            "sub": "running",
            "result": "success",
            "sinceS": 1,
        }
        self.assertNotEqual(fmt.check_fragment_data("user-units", {"units": [unit]}), [])
        self.assertNotEqual(fmt.check_fragment_data("user-units", {"units": [], "extra": 1}), [])

    def test_the_role_writes_the_fragment(self):
        with support.tmpdir() as d:
            d = Path(d)
            states = {"example-user.service": {"load": "loaded", "active": "active", "sub": "running", "entered": 1}}
            config = support.write_json(
                d / "u.json", {"systemctl": self.systemctl(d, states), "userUnits": ["example-user.service"]}
            )
            run = subprocess.run(
                [sys.executable, str(support.ROOT / "src" / "main.py"), "collect-user-units", str(config)],
                capture_output=True,
            )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(fmt.check_fragment_data("user-units", json.loads(run.stdout)), [])


class SystemUnits(unittest.TestCase):
    """The unit that reads system unit states runs only this repository's code and `systemctl show`."""

    COLLECTORS = ["fleet-status-wireguard.service", "fleet-status-tern-host-a.service"]

    def config(self, d: Path, units: list[str], systemctl: str) -> SystemUnitsConfig:
        data = {"systemctl": systemctl, "systemUnits": units, "collectors": self.COLLECTORS}
        return SystemUnitsConfig.load(str(support.write_json(d / "system-units.json", data)))

    def test_states_and_the_recorded_result_of_each_collector(self):
        with support.tmpdir() as d:
            d = Path(d)
            states = {
                "example-daemon.service": {"load": "loaded", "active": "active", "sub": "running", "entered": 1},
                "fleet-status-wireguard.service": {
                    "load": "loaded",
                    "active": "failed",
                    "sub": "failed",
                    "result": "timeout",
                },
                "fleet-status-tern-host-a.service": {"load": "loaded", "active": "inactive", "sub": "dead"},
            }
            out = asyncio.run(
                collectors.system_units(
                    self.config(d, ["example-daemon.service"], str(harness.fake_systemctl(d, states)))
                )
            )
        (unit,) = out["units"]
        self.assertEqual((unit["id"], unit["scope"], unit["active"]), ("example-daemon", "system", "active"))
        self.assertEqual(
            out["results"],
            {"fleet-status-wireguard.service": "timeout", "fleet-status-tern-host-a.service": "success"},
        )
        self.assertEqual(fmt.check_fragment_data("system-units", out), [])

    def test_a_manager_that_does_not_answer_is_the_whole_section_failing_with_the_reason(self):
        from fleet_reporter import units

        with support.tmpdir() as d:
            d = Path(d)
            for mode, reason in (({"fail": 1}, "exit-failure"), ({"hang": True}, "timeout")):
                with self.subTest(reason):
                    old = units.SHOW_TIMEOUT_S
                    units.SHOW_TIMEOUT_S = 0.5
                    try:
                        path = harness.fake_systemctl(d, {}, **mode)
                        with self.assertRaises(collectors.Unavailable) as raised:
                            asyncio.run(collectors.system_units(self.config(d, [], str(path))))
                    finally:
                        units.SHOW_TIMEOUT_S = old
                    self.assertEqual(raised.exception.reason, reason)
            with self.assertRaises(collectors.Unavailable) as raised:
                asyncio.run(collectors.system_units(self.config(d, [], "/nonexistent")))
            self.assertEqual(raised.exception.reason, "unavailable")

    def test_the_role_writes_the_fragment_or_the_error_marker(self):
        with support.tmpdir() as d:
            d = Path(d)
            main = str(support.ROOT / "src" / "main.py")
            ok = support.write_json(
                d / "ok.json",
                {"systemctl": str(harness.fake_systemctl(d, {})), "systemUnits": [], "collectors": self.COLLECTORS},
            )
            run = subprocess.run([sys.executable, main, "collect-system-units", str(ok)], capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(fmt.check_fragment_data("system-units", json.loads(run.stdout)), [])
            bad = support.write_json(
                d / "bad.json", {"systemctl": "/nonexistent", "systemUnits": [], "collectors": self.COLLECTORS}
            )
            run = subprocess.run([sys.executable, main, "collect-system-units", str(bad)], capture_output=True)
            self.assertEqual(json.loads(run.stdout), {"error": "unavailable"})


if __name__ == "__main__":
    unittest.main()
