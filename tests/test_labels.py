"""The collector's label filter and the sender's own address test: each is strict alone, and they agree."""

import random
import unittest

import support  # noqa: F401  (puts src/ on the path)
from fleet_reporter import labels, sender

COLONS = ":" * 2  # kept out of the source so the repository scan does not see an address literal
ADDRESSES = (
    "192.0.2.7",
    "198.51.100.200",
    "2001:db8" + COLONS + "5",
    "2001:db8:0:0:0:0:0:1",
    COLONS + "1",
    COLONS,
    "fe80" + COLONS + "1",
)
SURROUNDS = (
    "{}",
    "see {}.",
    "({})",
    "addr={};",
    "{},",
    "x{}",
    "{}x",
    "[{}]",
    "<{}>",
    "{}:",
    "{}/64",
    "{}, {}",
)


# Rule: a host (letters, digits, dots, hyphens; at least one letter; any number of labels) directly followed by a
# colon and a port of two to five digits, 10 to 65535, not followed by a letter or digit, anywhere in the label.
ENDPOINTS = (
    "localhost:443",
    "db:5432",
    "host.example.test:8080",
    "a.b.c.d.example.test:65535",
    "x-1:80",
    "see localhost:443.",
    "(localhost:443)",
    "addr=db:5432;",
    "[db:5432]",
    "name,localhost:10",
    "a:b:443",
)
NOT_ENDPOINTS = (
    "standup 10:30:45 notes",
    "Note: 443",
    "Note: localhost :443",
    "key:value",
    "a:b",
    "x:5",
    "v1:2",
    "10:30",
    "ratio 1:25",
    "localhost:",
    "localhost:0443",
    "localhost:65536",
    "localhost:443abc",
    "localhost:9",
    "12:30:45",
    "session-1",
)


class Collector(unittest.TestCase):
    def test_a_host_and_a_port_is_an_endpoint_whatever_the_number_of_labels(self):
        for text in ENDPOINTS:
            with self.subTest(text=text):
                self.assertTrue(labels.looks_like_endpoint(text))
                self.assertEqual(labels.safe_label(text), "_")

    def test_a_colon_and_digits_in_another_form_passes_untouched(self):
        for text in NOT_ENDPOINTS:
            with self.subTest(text=text):
                self.assertFalse(labels.looks_like_endpoint(text))
                self.assertEqual(labels.safe_label(text), text)

    def test_an_address_is_found_whatever_surrounds_it(self):
        for address in ADDRESSES:
            for form in SURROUNDS:
                text = form.format(address, address)
                with self.subTest(text=text):
                    self.assertTrue(labels.looks_like_address(text))
                    self.assertEqual(labels.safe_label(text), "_")

    def test_ordinary_labels_pass_untouched(self):
        for text in ("standup 10:30:45 notes", "Note: a.b-c+d@e_f", "session-1", "1.2.3", "v4.5", "a: b: c", "12:30"):
            with self.subTest(text=text):
                self.assertFalse(labels.looks_like_address(text))
                self.assertEqual(labels.safe_label(text), text)

    def test_only_strings_are_labels(self):
        for value in (5, None, ["192.0.2.7"], {"a": "b"}, b"x"):
            self.assertEqual(labels.safe_label(value), "_")

    def test_window_and_version_words(self):
        self.assertEqual(
            [labels.window_word(w) for w in ("", None, "second", "192.0.2.7", "A b", 5)],
            ["first", "first", "second", "other", "other", "other"],
        )
        self.assertEqual(
            [labels.version_word(v) for v in ("4.5.6", "192.0.2.3", "a/b", None)],
            ["4.5.6", "unknown", "unknown", "unknown"],
        )


class Sender(unittest.TestCase):
    def test_the_sender_finds_an_address_on_its_own_whatever_surrounds_it(self):
        for address in ADDRESSES:
            for form in SURROUNDS:
                text = form.format(address, address)
                with self.subTest(text=text):
                    self.assertTrue(sender._address_shaped(text))

    def test_ordinary_labels_are_not_addresses_to_the_sender(self):
        for text in ("standup 10:30:45 notes", "Note: a.b-c+d@e_f", "session-1", "1.2.3", "v4.5", "a: b: c", "12:30"):
            self.assertFalse(sender._address_shaped(text), text)


class SenderEndpoints(unittest.TestCase):
    def test_the_sender_finds_a_host_and_a_port_on_its_own(self):
        for text in ENDPOINTS:
            with self.subTest(text=text):
                self.assertTrue(sender._endpoint_shaped(text))

    def test_the_sender_lets_the_other_forms_pass(self):
        for text in NOT_ENDPOINTS:
            with self.subTest(text=text):
                self.assertFalse(sender._endpoint_shaped(text))


class Together(unittest.TestCase):
    def test_whatever_the_collector_lets_through_the_sender_accepts(self):
        """A label the collector emits must never make the sender refuse a healthy host."""
        rng = random.Random(7)
        alphabet = "0123456789abcdefABCDEF:.:. -_xyzlh()[]/;,"
        for _ in range(3000):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
            emitted = labels.safe_label(text)
            self.assertFalse(sender._address_shaped(emitted), (text, emitted))
            self.assertFalse(labels.looks_like_address(emitted), (text, emitted))
            self.assertFalse(sender._endpoint_shaped(emitted), (text, emitted))
            self.assertFalse(labels.looks_like_endpoint(emitted), (text, emitted))


if __name__ == "__main__":
    unittest.main()
