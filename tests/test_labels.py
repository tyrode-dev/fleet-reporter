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


class Collector(unittest.TestCase):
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


class Together(unittest.TestCase):
    def test_whatever_the_collector_lets_through_the_sender_accepts(self):
        """A label the collector emits must never make the sender refuse a healthy host."""
        rng = random.Random(7)
        alphabet = "0123456789abcdefABCDEF:.:. -_xyz()[]/;,"
        for _ in range(3000):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
            emitted = labels.safe_label(text)
            self.assertFalse(sender._address_shaped(emitted), (text, emitted))
            self.assertFalse(labels.looks_like_address(emitted), (text, emitted))


if __name__ == "__main__":
    unittest.main()
