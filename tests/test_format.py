"""The reference validator against the published fixtures, and the JSON Schema file against both."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import jsonschema
import make_fixtures
from fleet_reporter import format as fmt

FIXTURES = ROOT / "fixtures" / "v1"
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))
SCHEMA = json.loads((ROOT / "schema" / "fleet-status-v1.schema.json").read_text(encoding="utf-8"))


def schema_refuses(raw: bytes) -> bool:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError:
        return True
    validator = jsonschema.Draft202012Validator(SCHEMA)
    return next(validator.iter_errors(doc), None) is not None


class Published(unittest.TestCase):
    def test_the_generator_reproduces_every_published_file(self) -> None:
        files = make_fixtures.build()
        on_disk = sorted(str(p.relative_to(FIXTURES)) for p in FIXTURES.rglob("*.json"))
        self.assertEqual(sorted(files), on_disk)
        for name, text in files.items():
            self.assertEqual((FIXTURES / name).read_text(encoding="utf-8"), text, name)

    def test_the_manifest_lists_every_fixture_once(self) -> None:
        listed = [f["file"] for f in MANIFEST["fixtures"]]
        self.assertEqual(len(listed), len(set(listed)))
        on_disk = sorted(str(p.relative_to(FIXTURES)) for p in FIXTURES.rglob("*.json") if p.name != "manifest.json")
        self.assertEqual(sorted(listed), on_disk)

    def test_the_schema_file_is_itself_a_valid_schema(self) -> None:
        jsonschema.Draft202012Validator.check_schema(SCHEMA)

    def test_every_violation_code_is_covered_by_a_refused_fixture(self) -> None:
        covered = {f["code"] for f in MANIFEST["fixtures"] if f["expect"] == "invalid"}
        self.assertEqual(covered, set(fmt.CODES))

    def test_every_fixture_has_the_manifest_verdict(self) -> None:
        for entry in MANIFEST["fixtures"]:
            with self.subTest(entry["file"]):
                raw = (FIXTURES / entry["file"]).read_bytes()
                found = fmt.validate_body(raw)
                if entry["expect"] == "valid":
                    self.assertEqual(found, [])
                    self.assertFalse(schema_refuses(raw), "the schema file refuses a valid fixture")
                else:
                    self.assertTrue(found, "the validator accepts a refused fixture")
                    self.assertEqual(found[0].code, entry["code"], [str(v) for v in found])
                    self.assertEqual(schema_refuses(raw), entry["jsonSchemaRefuses"])

    def test_a_refused_fixture_is_refused_for_exactly_its_own_reason(self) -> None:
        for entry in MANIFEST["fixtures"]:
            if entry["expect"] == "invalid":
                with self.subTest(entry["file"]):
                    found = fmt.validate_body((FIXTURES / entry["file"]).read_bytes())
                    self.assertEqual({v.code for v in found}, {entry["code"]}, [str(v) for v in found])

    def test_valid_fixtures_are_consistent_with_their_session_names_option(self) -> None:
        for entry in MANIFEST["fixtures"]:
            if entry["expect"] != "valid":
                continue
            doc = json.loads((FIXTURES / entry["file"]).read_text(encoding="utf-8"))
            for host in doc["tern"]["hosts"]:
                if entry["sessionNames"] == "counts-only":
                    self.assertNotIn("sessions", host, entry["file"])
                    for client in host["clients"]:
                        self.assertTrue(
                            client["peer"] is None or client["peer"]["source"] == "inventory", entry["file"]
                        )

    def test_no_fixture_carries_an_address_or_a_key_shaped_value(self) -> None:
        import re

        for path in FIXTURES.rglob("*.json"):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", text), path.name)
            self.assertIsNone(re.search(r"[A-Za-z0-9+/]{43}=", text), path.name)


class Parsing(unittest.TestCase):
    def test_huge_integers_and_a_parser_that_gives_up_are_not_json_not_a_crash(self):
        self.assertEqual([v.code for v in fmt.validate_body(b'{"x": ' + b"9" * 5000 + b"}")], ["not-json"])
        original = fmt.json.loads

        def gives_up(*args, **kwargs):
            raise RecursionError

        fmt.json.loads = gives_up
        try:
            self.assertEqual([v.code for v in fmt.validate_body(b"[[[[]]]]")], ["not-json"])
        finally:
            fmt.json.loads = original

    def test_deep_nesting_is_refused(self):
        self.assertTrue(fmt.validate_body(b"[" * 30000 + b"]" * 30000))

    def test_counters_are_read_by_value(self):
        self.assertEqual(
            [fmt._whole(v) for v in (3, 3.0, 3e0, 2.5, float("inf"), True, "3")], [3, 3, 3, None, None, None, None]
        )

    def test_a_decimal_session_count_is_compared_like_an_integer(self):
        doc = json.loads((FIXTURES / "valid" / "full-names.json").read_text(encoding="utf-8"))
        host = doc["tern"]["hosts"][0]
        for count, ok in (
            (len(host["sessions"]), True),
            (float(len(host["sessions"])), True),
            (0.0, False),
            (1.0, False),
        ):
            host["sessionCount"] = count
            codes = [v.code for v in fmt.check_document(doc)]
            self.assertEqual(codes == [], ok, (count, codes))

    def test_units_are_limited_to_64_and_a_label_must_be_a_string(self):
        doc = json.loads((FIXTURES / "valid" / "full-names.json").read_text(encoding="utf-8"))
        unit = doc["services"]["units"][0]
        doc["services"]["units"] = [{**unit, "id": f"u{i}"} for i in range(64)]
        self.assertEqual(fmt.check_document(doc), [])
        doc["services"]["units"].append({**unit, "id": "u64"})
        self.assertEqual([v.code for v in fmt.check_document(doc)], ["over-limit"])
        doc["services"]["units"] = [{**unit, "id": 5}]
        self.assertEqual([v.code for v in fmt.check_document(doc)], ["wrong-type"])


class Labels(unittest.TestCase):
    def test_normalise(self) -> None:
        self.assertEqual(fmt.normalise_label("s\u00e9ance \u00ab x \u00bb"), "s_ance _ x _")
        self.assertEqual(fmt.normalise_label("a" * 60), "a" * 48)
        self.assertEqual(fmt.normalise_label(""), "_")
        self.assertEqual(fmt.normalise_label("Note: a.b-c+d@e_f"), "Note: a.b-c+d@e_f")
        self.assertEqual(fmt.normalise_label("\u65e5\u672c"), "__")
        for text in ["x/y", "\n", "\u00e9" * 100, "a\x00b"]:
            self.assertRegex(fmt.normalise_label(text), fmt.LABEL_RE)


if __name__ == "__main__":
    unittest.main()
