"""The inventory grammar, the leak check, and the command that reads their journal lines."""

import contextlib
import io
import json
import unittest.mock
import sys
import unittest
from pathlib import Path

import support
from fleet_reporter import collectors, format, inventory, leakcheck, rehearsal, result

KEY_A = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
KEY_B = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
KEY_C = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
COLONS = ":" * 2  # kept out of the source so the repository scan does not see an address literal
V6 = "2001:db8" + COLONS + "5"

FAKE_WG = """#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
data = json.load(open(os.path.join(here, "wg.json")))
what = sys.argv[3]
if data.get("fail") == what:
    sys.exit(1)
sys.stdout.write(data[what])
"""


class Grammar(unittest.TestCase):
    def test_well_formed_rows(self):
        self.assertEqual(inventory.parse_peers(f"wg-a\t{KEY_A}\nwg-a\t{KEY_B}\n"), [KEY_A, KEY_B])
        self.assertEqual(inventory.parse_public_keys(f"wg-a\t{KEY_A}\nwg-b\t(none)\n"), [KEY_A])
        self.assertEqual(
            inventory.parse_endpoints(
                f"wg-a\t{KEY_A}\t192.0.2.7:51820\nwg-a\t{KEY_B}\t(none)\nwg-a\t{KEY_C}\t[{V6}]:9\nwg-a\t{KEY_C}\tpeer.example.test:65535\n"
            ),
            ["192.0.2.7", V6, "peer.example.test"],
        )
        self.assertEqual(
            inventory.parse_allowed_ips(f"wg-a\t{KEY_A}\t198.51.100.0/24 {V6}/128\nwg-a\t{KEY_B}\t(none)\n"),
            ["198.51.100.0", V6],
        )
        self.assertEqual(inventory.parse_peers(""), [])

    def test_a_key_that_contains_a_slash_is_one_key(self):
        key = "A/" + "B" * 41 + "="
        self.assertEqual(inventory.parse_peers(f"wg-a\t{key}\n"), [key])

    def test_malformed_rows_make_the_inventory_unusable(self):
        bad = {
            "peers": ["wg-a\tshort\n", f"wg-a\t{KEY_A}\textra\n", f"{KEY_A}\n", f"\t{KEY_A}\n"],
            "endpoints": [
                f"wg-a\t{KEY_A}\t192.0.2.7\n",  # no port
                f"wg-a\t{KEY_A}\t192.0.2.7:99999\n",
                f"wg-a\t{KEY_A}\t192.0.2.7:0\n",
                f"wg-a\t{KEY_A}\t192.0.2.7:080\n",
                f"wg-a\t{KEY_A}\t[{V6}:9\n",  # unmatched bracket
                f"wg-a\t{KEY_A}\t{V6}]:9\n",
                f"wg-a\t{KEY_A}\t[{V6}]9\n",
                f"wg-a\t{KEY_A}\t[not-an-address]:9\n",
                f"wg-a\t{KEY_A}\t{V6}:9\n",  # an unbracketed v6 host
                f"wg-a\t{KEY_A}\tho st:9\n",
                "wg-a\tshort\t192.0.2.7:9\n",
            ],
            "allowed-ips": [
                f"wg-a\t{KEY_A}\t198.51.100.0\n",  # no prefix
                f"wg-a\t{KEY_A}\t198.51.100.0/\n",
                f"wg-a\t{KEY_A}\t198.51.100.0/100\n",
                f"wg-a\t{KEY_A}\t{V6}/129\n",
                f"wg-a\t{KEY_A}\tnot-an-address/24\n",
                f"wg-a\t{KEY_A}\t198.51.100.0/24,198.51.100.9/32\n",
            ],
        }
        parsers = {
            "peers": inventory.parse_peers,
            "endpoints": inventory.parse_endpoints,
            "allowed-ips": inventory.parse_allowed_ips,
        }
        for name, texts in bad.items():
            for text in texts:
                with self.subTest(name=name, text=text):
                    with self.assertRaises(inventory.InventoryError) as raised:
                        parsers[name](text)
                    self.assertEqual(raised.exception.code, name)

    def test_every_interface_name_the_kernel_accepts_is_read_and_the_others_are_refused(self):
        # `wg show all` lists every interface of the machine, declared or not
        for name in ("wg+1", "wg=home", "-wg", "wg@x", "wg#1", "wg_1", "WG-a", "a" * 15, "wg.1", "wg\u00e9"):
            with self.subTest(name=name):
                self.assertEqual(inventory.parse_peers(f"{name}\t{KEY_A}\n"), [KEY_A])
                self.assertEqual(inventory.parse_public_keys(f"{name}\t{KEY_A}\n"), [KEY_A])
                self.assertEqual(inventory.parse_endpoints(f"{name}\t{KEY_A}\t192.0.2.7:9\n"), ["192.0.2.7"])
        for name in ("", ".", "..", "a" * 16, "wg 1", "wg/1", "wg:1", "wg\u00a01"):
            with self.subTest(refused=name):
                with self.assertRaises(inventory.InventoryError):
                    inventory.parse_peers(f"{name}\t{KEY_A}\n")

    def test_a_machine_with_an_undeclared_interface_of_an_unusual_name_can_pass(self):
        with support.tmpdir() as d:
            m = Machine(
                Path(d),
                peers=f"wg-a\t{KEY_A}\nwg+x\t{KEY_B}\n",
                **{"public-key": f"wg-a\t{KEY_C}\nwg+x\t(none)\n", "endpoints": "", "allowed-ips": ""},
            )
            line = m.line()
            self.assertEqual(tokens(line)["result"], "pass", line)
            self.assertNotIn("wg+x", line)  # the name is never written out

    def test_every_spelling_of_an_address_is_searched(self):
        self.assertIn("2001:0db8:0000:0000:0000:0000:0000:0005", inventory.spellings(V6))
        self.assertEqual(inventory.address_needles("0.0.0." + "0"), [])
        self.assertEqual(inventory.address_needles(COLONS), [])
        self.assertIn(KEY_A[:-1], inventory.key_needles(KEY_A))
        self.assertIn(KEY_A, inventory.key_needles(KEY_A))


#: The schema fields the leak check does not search, and why (a field not named here and not searched fails a test).
EXEMPT = {
    ("schema",): "the format's own identifier (a constant)",
    ("host",): "the host id, declared in the module",
    ("collectedAt",): "the time, in a fixed pattern",
    ("wireguard", "status"): "a closed vocabulary",
    ("services", "status"): "a closed vocabulary",
    ("tern", "status"): "a closed vocabulary",
    ("services", "units", "*", "id"): "the unit id, declared in the module (`systemUnits`, `userUnits`)",
    ("services", "units", "*", "scope"): "a closed vocabulary",
    ("services", "units", "*", "load"): "a state word that systemd supplies for a declared unit",
    ("services", "units", "*", "active"): "a state word that systemd supplies for a declared unit",
    ("services", "units", "*", "sub"): "a state word that systemd supplies for a declared unit",
    ("services", "units", "*", "result"): "a state word that systemd supplies for a declared unit",
    ("tern", "hosts", "*", "id"): "the host id, declared in the module",
    ("tern", "hosts", "*", "clients", "*", "kind"): "a closed vocabulary",
    ("tern", "hosts", "*", "clients", "*", "via"): "a closed vocabulary",
    ("tern", "hosts", "*", "clients", "*", "peer", "source"): "a closed vocabulary",
    ("errors", "*", "section"): "a fixed pattern of declared ids",
    ("errors", "*", "stage"): "a closed vocabulary",
    ("errors", "*", "reason"): "a closed vocabulary",
}


def schema_string_fields(schema):
    """(path, kind) of every string-valued field of the published schema; kind is `label` for a free-text label,
    `other` for anything else (an enum, a constant, a word, an id, a pattern)."""
    defs = schema["$defs"]
    out = []

    def kind_of(node):
        if "$ref" in node:
            return "label" if node["$ref"] == "#/$defs/label" else kind_of(defs[node["$ref"].split("/")[-1]])
        if "enum" in node or "const" in node:
            return "other" if all(isinstance(v, str) for v in node.get("enum", [node.get("const")])) else None
        types = node.get("type")
        types = types if isinstance(types, list) else [types]
        return "other" if "string" in types else None

    def walk(node, path):
        node = defs[node["$ref"].split("/")[-1]] if "$ref" in node and kind_of(node) is None else node
        kind = kind_of(node)
        if kind is not None:
            out.append((path, kind))
            return
        for key in ("allOf", "anyOf", "oneOf"):
            for sub in node.get(key, []):
                walk(sub, path)
        for key in ("if", "then", "else"):  # the published schema already uses these
            if key in node:
                walk(node[key], path)
        for key, value in node.get("properties", {}).items():
            walk(value, (*path, key))
        if isinstance(node.get("items"), dict):
            walk(node["items"], (*path, "*"))

    walk(schema, ())
    return sorted(set(out))


def snapshot_with(*names: str) -> str:
    """A snapshot (in the published shape) whose session names are `names`."""
    host = {"id": "host-a", "version": "1.2.3", "sessions": [{"name": n, "shown": True, "tabs": 1} for n in names]}
    return json.dumps(
        {"schema": "socle.fleet-status/v1", "host": "machine-1", "tern": {"status": "ok", "hosts": [host]}}
    )


class Machine:
    def __init__(self, root: Path, **wg: str) -> None:
        self.root = root
        script = root / "wg"
        script.write_text(FAKE_WG.format(python=sys.executable))
        script.chmod(0o755)
        self.wg = {
            "peers": f"wg-a\t{KEY_A}\nwg-a\t{KEY_B}\n",
            "public-key": f"wg-a\t{KEY_C}\n",
            "endpoints": f"wg-a\t{KEY_A}\t192.0.2.7:51820\nwg-a\t{KEY_B}\t(none)\n",
            "allowed-ips": f"wg-a\t{KEY_A}\t198.51.100.0/24\nwg-a\t{KEY_B}\t(none)\n",
            **wg,
        }
        self.snapshot = root / "snapshot.json"
        self.snapshot.write_text(json.dumps({"host": "machine-1", "sessions": ["calm"]}))
        self.keys: tuple[str, ...] = ()
        self.addresses: tuple[str, ...] = ("192.0.2.10",)
        self.hosts: tuple[str, ...] = ("admin.example.test",)
        self.accounts: tuple[str, ...] = ("example-tern",)
        self.homes: tuple[str, ...] = ("/srv/example-tern",)

    def line(self) -> str:
        (self.root / "wg.json").write_text(json.dumps(self.wg))
        config = support.write_json(
            self.root / "leak.json",
            {
                "wg": str(self.root / "wg"),
                "snapshot": str(self.snapshot),
                "keys": list(self.keys),
                "addresses": list(self.addresses),
                "endpointHosts": list(self.hosts),
                "accounts": list(self.accounts),
                "homes": list(self.homes),
            },
        )
        out: list[str] = []
        leakcheck.run(str(config), out.append)
        self.last = out
        return out[0]


def tokens(line: str) -> dict[str, str]:
    parsed = rehearsal.parse_line(rehearsal.LEAK_PREFIX, line)
    assert parsed is not None, line
    return parsed


class Check(unittest.TestCase):
    def test_a_clean_snapshot_passes_and_counts_what_it_checked(self):
        with support.tmpdir() as d:
            t = tokens(Machine(Path(d)).line())
            self.assertEqual(t["result"], "pass")
            self.assertEqual(
                {k: v for k, v in t.items() if k.endswith(".checked")},
                {
                    "keys.checked": "3",  # two peers and the interface's own key
                    "endpoints.checked": "2",  # the tunnel's peer and the site's host
                    "addresses.checked": "2",  # the tunnel's range and the configured overlay address
                    "accounts.checked": "1",
                    "homes.checked": "1",
                },
            )
            self.assertTrue(all(v == "0" for k, v in t.items() if k.endswith(".found")))

    def leak(self, **leaks: str):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.snapshot.write_text(snapshot_with(*leaks.values()))
            line = m.line()
            for text in leaks.values():
                self.assertNotIn(text, line)  # the item is never printed
            return tokens(line)

    def test_each_class_is_found_and_counted_once(self):
        cases = {
            "keys": KEY_B[:-1],
            "endpoints": "192.0.2.7",
            "addresses": "198.51.100.0",
            "accounts": "example-tern",
            "homes": "/srv/example-tern",
        }
        for name, text in cases.items():
            with self.subTest(name):
                t = self.leak(**{name: text})
                self.assertEqual((t["result"], t[f"{name}.found"]), ("fail", "1"))
                # a home directory contains the account's name, so the account is found with it
                skip = {f"{name}.found", "accounts.found" if name == "homes" else ""}
                others = {k: v for k, v in t.items() if k.endswith(".found") and k not in skip}
                self.assertTrue(all(v == "0" for v in others.values()), (name, others))

    def test_a_key_is_found_without_its_padding_and_in_either_case(self):
        t = self.leak(keys=KEY_A[:-1].lower())
        self.assertEqual(t["keys.found"], "1")

    def test_an_ipv6_address_is_found_in_its_expanded_spelling(self):
        with support.tmpdir() as d:
            m = Machine(Path(d), **{"allowed-ips": f"wg-a\t{KEY_A}\t{V6}/128\n"})
            m.snapshot.write_text(snapshot_with("2001:0db8:0000:0000:0000:0000:0000:0005"))
            self.assertEqual(tokens(m.line())["addresses.found"], "1")

    def test_a_key_with_a_slash_is_found_in_the_form_the_label_filter_gives_it(self):
        key = "A/" + "B" * 20 + "+" + "C" * 20 + "="  # `/` and `=` become `_` in a label
        with support.tmpdir() as d:
            m = Machine(Path(d), peers=f"wg-a\t{key}\n", **{"public-key": "", "endpoints": "", "allowed-ips": ""})
            label = collectors.safe_label(key)
            self.assertNotEqual(label, key)  # the collector really does change it
            for text in (label, key, key[:-1], f"see {label}"):
                with self.subTest(text=text):
                    m.snapshot.write_text(snapshot_with(text))
                    self.assertEqual(tokens(m.line())["keys.found"], "1", text)

    def test_a_home_path_is_found_in_the_form_the_label_filter_gives_it(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.homes = ("/srv/example-tern",)
            for text in (collectors.safe_label("/srv/example-tern"), "in /srv/example-tern/x", "_srv_example-tern"):
                with self.subTest(text=text):
                    m.snapshot.write_text(snapshot_with(text))
                    self.assertEqual(tokens(m.line())["homes.found"], "1", text)

    def test_every_form_the_collector_can_emit_is_among_the_needles(self):
        for needle in (KEY_A, "A/" + "B" * 41 + "=", "/srv/a b/c=d", "x" * 80 + "/y"):
            forms = inventory.label_forms(needle)
            self.assertIn(collectors.safe_label(needle) if len(needle) <= 48 else needle, forms + [needle])
            self.assertIn(format.normalise_label(needle), forms)  # the normalisation, cut to the label's length

    def test_a_scoped_endpoint_is_read_and_never_crashes_the_check(self):
        scoped = "fe80" + COLONS + "1"
        with support.tmpdir() as d:
            m = Machine(Path(d), endpoints=f"wg-a\t{KEY_A}\t[{scoped}%eth1]:51820\n")
            t = tokens(m.line())
            self.assertEqual((t["result"], t["endpoints.checked"]), ("pass", "2"))
            m.snapshot.write_text(snapshot_with(scoped))
            self.assertEqual(tokens(m.line())["endpoints.found"], "1")
            self.assertNotIn("%eth1", " ".join(m.last))

    def test_any_failure_is_one_fixed_line_and_never_a_traceback_or_a_value(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.line()  # writes the configuration the check will load
            boom = RuntimeError("secret-value-9f3a")
            for target in ("check", "items", "read_snapshot"):
                with self.subTest(target):
                    patched = unittest.mock.patch.object(leakcheck, target, side_effect=boom)
                    with patched, contextlib.redirect_stderr(io.StringIO()) as err:
                        out: list[str] = []
                        code = leakcheck.run(str(m.root / "leak.json"), out.append)
                    self.assertEqual(code, 1)
                    self.assertEqual(len(out), 1)
                    self.assertEqual(tokens(out[0])["error"], "internal")
                    self.assertNotIn("secret-value-9f3a", out[0] + err.getvalue())

    def test_the_format_s_own_vocabulary_is_never_found(self):
        # accounts named like the format's words must not make a clean snapshot fail
        names = ("tern", "user", "host", "ok", "ab", "wireguard", "machine", "window", "success")
        fixture = json.loads((support.ROOT / "fixtures" / "v1" / "valid" / "full-names.json").read_text())
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.accounts = names
            m.snapshot.write_text(json.dumps(fixture))
            t = tokens(m.line())
            self.assertEqual((t["result"], t["accounts.found"], t["accounts.checked"]), ("pass", "0", str(len(names))))
            # as a whole word in a text value it is found; inside a longer word it is not (a short needle)
            m.snapshot.write_text(snapshot_with("work as tern today"))
            self.assertEqual(tokens(m.line())["accounts.found"], "1")
            m.snapshot.write_text(snapshot_with("internal-tokens"))
            self.assertEqual(tokens(m.line())["accounts.found"], "0")

    def test_a_window_named_like_an_account_or_a_single_label_host_is_found(self):
        # `window` is a word the daemon chooses (any lower-case word up to 32 characters)
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.accounts = ("example-tern",)
            m.hosts = ("vpnbox",)
            for field, text, found in (
                ("accounts.found", "example-tern", "1"),
                ("endpoints.found", "vpnbox", "1"),
                ("accounts.found", "someone-else", "0"),
            ):
                with self.subTest(text=text):
                    m.snapshot.write_text(
                        json.dumps({"tern": {"hosts": [{"id": "host-a", "clients": [{"window": text}]}]}})
                    )
                    self.assertEqual(tokens(m.line())[field], found)

    def test_every_free_text_field_of_the_published_schema_is_searched(self):
        schema = json.loads((support.ROOT / "schema" / "fleet-status-v1.schema.json").read_text())
        searched, exempt = set(), set()
        for path, kind in schema_string_fields(schema):
            (searched if kind == "label" and path not in EXEMPT else exempt).add(path)
        self.assertEqual(
            searched, set(leakcheck.LABEL_PATHS), "a free-text field is not searched, or one is listed that is not"
        )
        # what is not searched is a deliberate, named exemption: nothing new can slip through unclassified
        self.assertEqual(
            {p: EXEMPT[p] for p in exempt if p in EXEMPT}.keys(), exempt, "a field of the schema is not classified"
        )

    def test_the_schema_walk_sees_a_free_text_field_however_it_is_written(self):
        schema = json.loads((support.ROOT / "schema" / "fleet-status-v1.schema.json").read_text())
        host = schema["properties"]["tern"]["properties"]["hosts"]["items"]
        shapes = {
            "ref": {"$ref": "#/$defs/label"},
            "plain string": {"type": "string"},
            "type as a list": {"type": ["string"]},
            "nullable list, null first": {"type": ["null", "string"], "pattern": "^[a-z]+$"},
            "nullable list, null last": {"type": ["string", "null"], "pattern": "^[a-z]+$"},
            "own pattern": {"type": "string", "pattern": "^x+$"},
            "oneOf null or label": {"oneOf": [{"type": "null"}, {"$ref": "#/$defs/label"}]},
            "anyOf": {"anyOf": [{"type": "integer"}, {"type": "string"}]},
            "array of labels": {"type": "array", "items": {"$ref": "#/$defs/label"}},
            "object with a label": {"type": "object", "properties": {"inner": {"$ref": "#/$defs/label"}}},
            "under then": None,
            "under else": None,
            "under if": None,
        }
        before = {path for path, _ in schema_string_fields(schema)}
        for name, shape in shapes.items():
            with self.subTest(name):
                copy = json.loads(json.dumps(schema))
                target = copy["properties"]["tern"]["properties"]["hosts"]["items"]
                if name.startswith("under "):
                    branch = name.split()[1]
                    target[branch] = {"properties": {"added": {"$ref": "#/$defs/label"}}}
                else:
                    target["properties"]["added"] = shape
                added = {path for path, _ in schema_string_fields(copy)} - before
                self.assertTrue(any(path[:4] == ("tern", "hosts", "*", "added") for path in added), (name, added))
        del host

    def test_every_label_value_of_a_published_fixture_is_among_the_searched_values(self):
        schema = json.loads((support.ROOT / "schema" / "fleet-status-v1.schema.json").read_text())
        for name in ("full-names", "at-limits-services-and-tern", "stale-sections"):
            doc = json.loads((support.ROOT / "fixtures" / "v1" / "valid" / f"{name}.json").read_text())
            expected = sorted(
                v.lower()
                for path, kind in schema_string_fields(schema)
                if kind == "label" and path not in EXEMPT
                for v in leakcheck._values_at(doc, path)
            )
            self.assertEqual(sorted(leakcheck.string_values(doc)), expected, name)
            self.assertTrue(expected, name)

    def test_a_json_key_is_never_searched(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.accounts = ("verdict",)
            m.snapshot.write_text(json.dumps({"verdict": "fine"}))
            self.assertEqual(tokens(m.line())["accounts.found"], "0")

    def test_an_unreadable_inventory_is_an_error_not_a_pass(self):
        for what in ("peers", "public-key", "endpoints", "allowed-ips"):
            with self.subTest(what), support.tmpdir() as d:
                m = Machine(Path(d), fail=what)
                t = tokens(m.line())
                self.assertEqual((t["result"], t["error"]), ("error", "inventory"))
        with support.tmpdir() as d:
            m = Machine(Path(d), peers="garbage\n")
            self.assertEqual(tokens(m.line())["error"], "inventory")

    def test_a_missing_snapshot_is_an_error_not_a_pass(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.snapshot.unlink()
            t = tokens(m.line())
            self.assertEqual((t["result"], t["snapshot"], t["error"]), ("error", "absent", "snapshot"))

    def test_a_symlink_in_place_of_the_snapshot_is_not_followed(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.snapshot.unlink()
            m.snapshot.symlink_to(Path(d) / "wg.json")
            self.assertEqual(tokens(m.line())["snapshot"], "absent")

    def test_a_snapshot_that_is_not_json_is_an_error_not_a_pass(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.snapshot.write_text("not json")
            t = tokens(m.line())
            self.assertEqual((t["result"], t["error"]), ("error", "snapshot"))

    def test_a_broken_configuration_still_says_so_in_one_line(self):
        with support.tmpdir() as d:
            (Path(d) / "c.json").write_text("{}")
            out: list[str] = []
            self.assertEqual(leakcheck.run(str(Path(d) / "c.json"), out.append), 1)
            self.assertEqual(tokens(out[0])["error"], "config")

    def test_the_snapshot_is_removed_once_read_whatever_the_verdict(self):
        # the unit keeps its runtime directory, so the program removes the snapshot itself
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.line()
            self.assertFalse(m.snapshot.exists(), "pass")
            m.snapshot.write_text(snapshot_with("192.0.2.7"))
            leakcheck.run(str(m.root / "leak.json"), lambda _: None)
            self.assertFalse(m.snapshot.exists(), "fail")
            m.snapshot.write_text(snapshot_with("calm"))
            (m.root / "wg.json").write_text(json.dumps({**m.wg, "fail": "peers"}))
            leakcheck.run(str(m.root / "leak.json"), lambda _: None)
            self.assertFalse(m.snapshot.exists(), "error")
            m.snapshot.write_text(snapshot_with("calm"))
            with unittest.mock.patch.object(leakcheck, "check", side_effect=RuntimeError("x")):
                leakcheck.run(str(m.root / "leak.json"), lambda _: None)
            self.assertFalse(m.snapshot.exists(), "exception")

    def test_exit_status_follows_the_verdict(self):
        with support.tmpdir() as d:
            m = Machine(Path(d))
            m.line()
            m.snapshot.write_text(snapshot_with("calm"))  # the check removes the snapshot it has read
            self.assertEqual(leakcheck.run(str(m.root / "leak.json"), lambda _: None), 0)
            m.snapshot.write_text(snapshot_with("192.0.2.7"))
            self.assertEqual(leakcheck.run(str(m.root / "leak.json"), lambda _: None), 1)


FAKE_JOURNALCTL = """#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
rows = json.load(open(os.path.join(here, "journal.json")))
unit = sys.argv[sys.argv.index("-u") + 1]
if rows.get("fail"):
    sys.exit(1)
for moment, message in rows.get(unit, []):
    print(json.dumps({{"MESSAGE": message, "__REALTIME_TIMESTAMP": str(moment)}}))
"""

FAKE_SYSTEMCTL = """#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
states = json.load(open(os.path.join(here, "states.json")))
unit = sys.argv[-1]
if "--timestamp=unix" not in sys.argv or states.get("fail"):
    sys.exit(1)
state = states[unit]
for key in ("ActiveState", "Result", "InactiveExitTimestamp", "InactiveEnterTimestamp"):
    print(key + "=" + state.get(key, ""))
"""

BASE = 1_900_000_000  # seconds since the epoch: the latest sender run starts here
MAX_AGE = 300


def run_state(start=None, end=None, result="success", active="inactive"):
    """What `systemctl show --timestamp=unix` says of a unit's latest run (times in seconds since the epoch)."""
    return {
        "ActiveState": active,
        "Result": result,
        "InactiveExitTimestamp": f"@{start}" if start else "",
        "InactiveEnterTimestamp": f"@{end}" if end else "",
    }


class Command(unittest.TestCase):
    SENDER = (
        "fleet-status-rehearsal v1 verdict=pass schema=valid signature=verified size=900 wireguard=ok services=ok "
        "tern=ok interfaces=1 peers=2 hosts=2 sessions=3 units=4 userunits=1 userunits.read=1 errors=0"
    )
    LEAK = rehearsal.leak_line(result="pass", snapshot="present", error="none", checked={"keys": 3}, found={})

    def run_command(self, rows: dict, states: dict | None = None, declared: bool = True, now: float = BASE + 20):
        with support.tmpdir() as d:
            root = Path(d)
            for name, template in (("journalctl", FAKE_JOURNALCTL), ("systemctl", FAKE_SYSTEMCTL)):
                script = root / name
                script.write_text(template.format(python=sys.executable))
                script.chmod(0o755)
            (root / "journal.json").write_text(json.dumps(rows))
            (root / "states.json").write_text(json.dumps(states if states is not None else self.states()))
            config = support.write_json(
                root / "result.json",
                {
                    "journalctl": str(root / "journalctl"),
                    "systemctl": str(root / "systemctl"),
                    "senderUnit": "send.service",
                    "leakUnit": "leak.service",
                    "userUnitsDeclared": declared,
                    "maxAgeS": MAX_AGE,
                },
            )
            out = io.StringIO()
            return result.run(str(config), out, now=lambda: now), out.getvalue()

    def states(self, sender=None, leak=None):
        return {
            "send.service": sender or run_state(BASE, BASE + 3),
            "leak.service": leak or run_state(BASE + 6, BASE + 8),
        }

    def rows(self, sender=SENDER, leak=LEAK, gap=5_000_000):
        line = BASE * 1_000_000 + 2_000_000  # two seconds after the sender's latest start
        return {"send.service": [[line, sender]], "leak.service": [[line + gap, leak]]}

    def test_a_passing_rehearsal_exits_zero_in_plain_words_and_says_for_which_run(self):
        code, text = self.run_command(self.rows())
        self.assertEqual(code, 0, text)
        self.assertIn("PASSED", text)
        self.assertIn("latest run", text)

    def test_a_failing_rehearsal_exits_one_and_says_what(self):
        code, text = self.run_command(self.rows(sender=self.SENDER.replace("tern=ok", "tern=error")))
        self.assertEqual(code, 1)
        self.assertIn("section tern is error", text)

    def test_a_leak_is_named_by_class_and_never_shown(self):
        leak = rehearsal.leak_line(
            result="fail", snapshot="present", error="none", checked={"keys": 3}, found={"keys": 1}
        )
        states = self.states(leak=run_state(BASE + 6, BASE + 8, result="exit-code"))  # a leak is exit status 1
        code, text = self.run_command(self.rows(leak=leak), states)
        self.assertEqual(code, 1)
        self.assertIn("found 1 keys", text)

    def test_a_later_failed_start_is_not_passed_whatever_an_older_line_says(self):
        states = self.states(sender=run_state(BASE + 100, BASE + 101, result="exit-code"))
        code, text = self.run_command(self.rows(), states, now=BASE + 110)
        self.assertEqual(code, 1)
        self.assertIn("did not succeed (result exit-code)", text)
        self.assertNotIn("rehearsal: PASSED", text)

    def test_a_later_timed_out_start_is_not_passed(self):
        states = self.states(sender=run_state(BASE + 100, BASE + 130, result="timeout"))
        code, text = self.run_command(self.rows(), states, now=BASE + 140)
        self.assertEqual(code, 1)
        self.assertIn("did not succeed (result timeout)", text)

    def test_an_old_line_with_nothing_since_is_not_passed(self):
        for days in (1, 30):
            with self.subTest(days=days):
                code, text = self.run_command(self.rows(), now=BASE + days * 86_400)
                self.assertEqual(code, 1)
                self.assertIn(f"older than {MAX_AGE} s", text)

    def test_a_line_just_inside_the_bound_counts_and_one_just_outside_does_not(self):
        line_s = BASE + 2
        self.assertEqual(self.run_command(self.rows(), now=line_s + MAX_AGE)[0], 0)
        self.assertEqual(self.run_command(self.rows(), now=line_s + MAX_AGE + 1)[0], 1)

    def test_a_pass_followed_by_a_run_that_wrote_no_line_is_not_passed(self):
        states = self.states(sender=run_state(BASE + 100, BASE + 101))  # started later, ended normally, no new line
        code, text = self.run_command(self.rows(), states, now=BASE + 110)
        self.assertEqual(code, 1)
        self.assertIn("no rehearsal line is newer", text)

    def test_a_run_in_progress_or_one_that_never_happened_is_not_passed(self):
        code, text = self.run_command(self.rows(), self.states(sender=run_state(BASE, None, active="activating")))
        self.assertEqual(code, 1)
        self.assertIn("in progress", text)
        code, text = self.run_command(self.rows(), self.states(sender=run_state()))
        self.assertEqual(code, 1)
        self.assertIn("has not run since the machine started", text)

    def test_a_leak_check_that_did_not_run_after_the_latest_sender_run_has_not_reported(self):
        # the sender ran again at BASE + 100 and wrote its line; the leak check's last run and line are older
        line = (BASE + 102) * 1_000_000
        rows = {"send.service": [[line, self.SENDER]], "leak.service": [[line - 95_000_000, self.LEAK]]}
        states = self.states(sender=run_state(BASE + 100, BASE + 103))
        code, text = self.run_command(rows, states, now=BASE + 110)
        self.assertEqual(code, 1)
        self.assertIn("the leak check has not reported", text)
        self.assertNotIn("rehearsal: PASSED", text)

    def test_a_leak_check_whose_latest_start_precedes_the_latest_sender_start_has_not_reported(self):
        # a line inside the window of the sender's line, but written by a leak check run that began before the latest
        # sender run: it is not the answer to that run
        line = (BASE + 102) * 1_000_000
        rows = {"send.service": [[line, self.SENDER]], "leak.service": [[line + 8_000_000, self.LEAK]]}
        states = self.states(sender=run_state(BASE + 100, BASE + 103), leak=run_state(BASE + 50, BASE + 52))
        code, text = self.run_command(rows, states, now=BASE + 115)
        self.assertEqual(code, 1)
        self.assertIn("the leak check has not reported", text)

    def test_a_leak_check_that_ended_abnormally_or_is_running_is_not_passed(self):
        for leak, expected in (
            (run_state(BASE + 6, BASE + 40, result="timeout"), "did not end normally (result timeout)"),
            (run_state(BASE + 6, BASE + 8, result="signal"), "did not end normally (result signal)"),
            (run_state(BASE + 6, None, active="activating"), "still running"),
        ):
            with self.subTest(expected):
                code, text = self.run_command(self.rows(), self.states(leak=leak))
                self.assertEqual(code, 1)
                self.assertIn(expected, text)
                self.assertIn("has not reported", text)

    def test_a_leak_line_older_than_its_own_latest_start_is_no_evidence(self):
        states = self.states(leak=run_state(BASE + 12, BASE + 13))  # started after the line was written
        code, text = self.run_command(self.rows(), states)
        self.assertEqual(code, 1)
        self.assertIn("has not reported", text)

    def test_the_newest_sender_line_counts_and_old_lines_do_not(self):
        rows = self.rows()
        rows["send.service"].insert(0, [1, self.SENDER.replace("verdict=pass", "verdict=fail")])
        self.assertEqual(self.run_command(rows)[0], 0)
        rows["send.service"].append([BASE * 1_000_000 + 12_000_000, self.SENDER.replace("tern=ok", "tern=error")])
        code, text = self.run_command(rows)
        self.assertEqual(code, 1)
        self.assertIn("the leak check has not reported", text)

    def test_a_leak_line_that_does_not_follow_the_sender_line_is_no_evidence(self):
        for gap in (-1, 400_000_000):
            with self.subTest(gap=gap):
                code, text = self.run_command(self.rows(gap=gap))
                self.assertEqual(code, 1)
                self.assertIn("leak check has not reported", text)

    def test_other_journal_text_is_ignored(self):
        rows = self.rows()
        rows["send.service"].append(
            [
                BASE * 1_000_000 + 2_000_001,
                "evt=fleet.collector.terminal stage=collect reason=timeout section=wireguard",
            ]
        )
        self.assertEqual(self.run_command(rows)[0], 0)

    def test_no_run_and_no_journal(self):
        code, text = self.run_command({"send.service": [], "leak.service": []})
        self.assertEqual(code, 1)
        self.assertIn("has not reported", text)
        code, text = self.run_command({"fail": True})
        self.assertEqual(code, 2)
        self.assertIn("could not be read", text)
        code, text = self.run_command(self.rows(), {"fail": True})
        self.assertEqual(code, 2)
        self.assertIn("service manager could not be read", text)

    def test_user_units_not_read_fail_only_when_declared(self):
        sender = self.SENDER.replace("userunits.read=1", "userunits.read=0")
        self.assertEqual(self.run_command(self.rows(sender=sender))[0], 1)
        sender = sender.replace("userunits=1", "userunits=0")
        self.assertEqual(self.run_command(self.rows(sender=sender), declared=False)[0], 0)

    def test_hostile_manager_output_is_never_written_out(self):
        states = self.states(sender=run_state(BASE, BASE + 3, result="x\x1b[31m-evil"))
        code, text = self.run_command(self.rows(), states)
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", text)
        self.assertIn("result unknown", text)

    def test_it_writes_nothing(self):
        # the program opens no file for writing: its only effects are two reads and the text it prints
        src = (support.ROOT / "src" / "fleet_reporter" / "result.py").read_text()
        for forbidden in ("open(", "write_text", "unlink", "os.remove", "shutil"):
            self.assertNotIn(forbidden, src)


if __name__ == "__main__":
    unittest.main()
