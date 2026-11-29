"""The repository scan finds what AGENTS.md says it finds, passes the repository, and fails on a planted example."""

import base64
import contextlib
import io
import json
import shutil
import sys
import unittest
from pathlib import Path

import support
from support import ROOT

sys.path.insert(0, str(ROOT / "tools"))
import scan  # noqa: E402


def dotted(*parts: int) -> str:
    return ".".join(str(p) for p in parts)


# Every example is assembled at run time so that this file holds none of them. The reserved top-level domain
# `.invalid` (RFC 2606) stands for any real domain; only synthetic markers are ever joined from pieces.
INVALID = "." + "invalid"
PLANTED = {
    "private-key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
    "bare-private-key": "MC4CAQAw" + "BQYDK2VwBCIEI" + base64.b64encode(bytes(range(7, 39))).decode().rstrip("="),
    "token-or-secret": "gh" + "p_" + "a" * 36,
    "key-shaped-value": "key = " + base64.b64encode(bytes(range(32))).decode(),
    "key-shaped-value-after-equals": "key=" + base64.b64encode(bytes(range(1, 33))).decode(),
    "address-outside-documentation-range": "peer at " + dotted(10, 1, 2, 3),
    "address-ipv6-compressed": "peer " + ":".join(["2001", "db9", "0", "0", "0", "0", "0", ""]) + ":",
    "address-ipv6-unspecified": "listen on " + ":" + ":" + " all",
    "address-ipv6-unspecified-url-host": "listen on http://[" + ":" * 2 + "]:8080/",
    "mac-address": "mac " + ":".join(["02", "00", "5e", "10", "00", "01"]),
    "home-path": "path " + "/" + "home" + "/someone/project",
    "endpoint-outside-allowed-hosts": "https://" + "admin." + "machine-1" + INVALID + "/api",
    "hostname-outside-allowed-hosts": "reach admin." + "machine-1" + INVALID + " now",
    "email-outside-allowed-hosts": "someone" + "@" + "machine-1" + INVALID,
}
RULE = {
    "bare-private-key": "private-key",
    "key-shaped-value-after-equals": "key-shaped-value",
    "address-ipv6-compressed": "address-outside-documentation-range",
    "address-ipv6-unspecified": "address-outside-documentation-range",
    "address-ipv6-unspecified-url-host": "address-outside-documentation-range",
}


def run(root: Path) -> list[tuple[str, int, str]]:
    return scan.scan(root)


class Rules(unittest.TestCase):
    def setUp(self):
        self.tmp = support.tmpdir()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, text: str, name: str = "file.txt") -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")

    def test_each_rule_fires_on_its_planted_example(self):
        for label, text in PLANTED.items():
            with self.subTest(label):
                self.put(text)
                self.assertEqual([r for _, _, r in run(self.root)], [RULE.get(label, label)])

    def test_an_ipv6_address_and_a_private_range_are_found(self):
        self.put("addr " + ":".join(["fd00", "1", "0", "0", "0", "0", "0", "2"]))
        self.assertEqual([r for _, _, r in run(self.root)], ["address-outside-documentation-range"])
        self.put("addr " + dotted(192, 168, 1, 10))
        self.assertEqual([r for _, _, r in run(self.root)], ["address-outside-documentation-range"])

    def test_documentation_ranges_and_placeholders_pass(self):
        self.put(
            "\n".join(
                [
                    dotted(192, 0, 2, 10) + " " + dotted(198, 51, 100, 1) + " " + dotted(203, 0, 113, 255) + "/32",
                    ":".join(["2001", "db8", "", "1"]) + " " + ":".join(["2001", "db8", "1", "", "2"]),
                    "a clock 03:04:05 and a version 1.2.3 and 7.8.9 and 4.26.0",
                    "https://admin.example.test/api https://localhost:8443/x https://github.com/tyrode-dev/fleet-reporter admin.example.test",
                    "key " + base64.b64encode(bytes([7]) * 32).decode(),  # visibly synthetic: one repeated byte
                    "hash sha256-" + base64.b64encode(bytes(range(32))).decode(),
                    "someone@example.test",
                ]
            )
        )
        self.assertEqual(run(self.root), [])

    def test_findings_do_not_repeat_the_matching_text(self):
        self.put(PLANTED["token-or-secret"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(scan.main(["scan", str(self.root)]), 1)
        self.assertNotIn("a" * 10, out.getvalue())

    def vectors(self, notice: str, extra: dict | None = None, name: str | None = None) -> None:
        public = base64.b64encode(bytes(range(32))).decode()
        other = base64.b64encode(bytes(range(32, 64))).decode()
        data = {"notice": notice, "publicKeyBase64": public, "otherPublicKeyBase64": other, **(extra or {})}
        self.put(json.dumps(data), name or scan.TEST_MATERIAL)

    def test_the_test_material_exemption_is_the_two_published_keys_in_that_file_under_its_notice(self):
        self.vectors("TEST MATERIAL. x")
        self.assertEqual(run(self.root), [])
        # Any other key-shaped value in the same file is still refused, whatever the notice says.
        self.vectors("TEST MATERIAL. x", {"key": base64.b64encode(bytes(range(64, 96))).decode()})
        self.assertEqual([r for _, _, r in run(self.root)], ["key-shaped-value"])
        self.vectors("other")
        self.assertEqual([r for _, _, r in run(self.root)], ["key-shaped-value"] * 2)
        (self.root / scan.TEST_MATERIAL).unlink()
        self.vectors("TEST MATERIAL. x", name="other.json")
        self.assertEqual([r for _, _, r in run(self.root)], ["key-shaped-value"] * 2)

    def test_a_reserved_domain_endpoint_is_refused_as_any_real_one_would_be(self):
        self.put("post to " + "https://" + "admin.example.org/x")  # an allowed documentation host passes
        self.assertEqual(run(self.root), [])
        self.put("post to " + PLANTED["endpoint-outside-allowed-hosts"])
        self.assertEqual([r for _, _, r in run(self.root)], ["endpoint-outside-allowed-hosts"])

    def test_a_binary_file_is_a_finding(self):
        (self.root / "blob").write_bytes(b"\xff\xfe\x00")
        self.assertEqual([r for _, _, r in run(self.root)], ["unreadable-or-binary-file"])


class Repository(unittest.TestCase):
    def test_the_repository_is_clean(self):
        self.assertEqual(run(ROOT), [])

    def test_a_planted_example_in_a_copy_of_the_repository_fails_the_scan(self):
        with support.tmpdir() as d:
            copy = Path(d) / "copy"
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", ".ruff_cache"))
            self.assertEqual(run(copy), [])
            for name, text in PLANTED.items():
                with self.subTest(name):
                    planted = copy / "README.md"
                    original = planted.read_text(encoding="utf-8")
                    planted.write_text(original + "\n" + text + "\n", encoding="utf-8")
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(scan.main(["scan", str(copy)]), 1)
                    planted.write_text(original, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(scan.main(["scan", str(copy)]), 0)

    def test_a_planted_key_in_any_tracked_kind_of_file_fails_it(self):
        with support.tmpdir() as d:
            copy = Path(d) / "copy"
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", ".ruff_cache"))
            for name in (
                "nix/module.nix",
                "src/fleet_reporter/sender.py",
                "fixtures/v1/valid/full-names.json",
                "flake.lock",
            ):
                with self.subTest(name):
                    target = copy / name
                    original = target.read_text(encoding="utf-8")
                    target.write_text(original + "\n" + PLANTED["private-key"] + "\n", encoding="utf-8")
                    self.assertEqual([r for _, _, r in run(copy)], ["private-key"])
                    target.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
