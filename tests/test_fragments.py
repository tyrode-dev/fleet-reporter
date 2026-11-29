"""Reading one fragment: each defence is shown on its own, by making the others unable to act."""

import os
import stat
import tempfile
import types
import unittest
from pathlib import Path

import support  # noqa: F401  (puts src/ on the path)
from fleet_reporter import fragments
from fleet_reporter.fragments import MAX_FRAGMENT_BYTES, FragmentError, read_fragment


class Reading(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-reporter-frag-")
        self.dir = Path(self.tmp.name)
        self.fd = os.open(self.dir, os.O_RDONLY | os.O_DIRECTORY)
        self._read, self._fstat = os.read, os.fstat

    def tearDown(self):
        os.read, os.fstat = self._read, self._fstat
        os.close(self.fd)
        self.tmp.cleanup()

    def write(self, data: bytes, name="f.json") -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def outcome(self, name="f.json"):
        try:
            return ("ok", read_fragment(self.fd, name))
        except FragmentError as exc:
            return (exc.stage, exc.reason)

    def never_read(self):
        def refuse(*args):
            raise AssertionError("the file was read although its size already decided")

        os.read = refuse

    # --- which file -------------------------------------------------------------------------------
    def test_a_missing_file_is_no_output(self):
        self.assertEqual(self.outcome("absent.json"), ("collect", "no-output"))

    def test_a_file_that_cannot_be_opened_is_no_output(self):
        path = self.write(b"{}")
        path.chmod(0)
        if os.access(path, os.R_OK):
            self.skipTest("running with the right to read anything")
        self.assertEqual(self.outcome(), ("collect", "no-output"))

    # --- size and emptiness, each check alone -----------------------------------------------------
    def test_an_empty_file_is_decided_before_it_is_read(self):
        self.write(b"")
        self.never_read()
        self.assertEqual(self.outcome(), ("collect", "no-output"))

    def test_a_file_that_turns_out_empty_when_read_is_no_output(self):
        self.write(b"{}")
        os.read = lambda fd, n: b""
        self.assertEqual(self.outcome(), ("collect", "no-output"))

    def test_an_oversized_file_is_decided_before_it_is_read(self):
        self.write(b" " * (MAX_FRAGMENT_BYTES + 1))
        self.never_read()
        self.assertEqual(self.outcome(), ("handoff", "oversize"))

    def test_a_file_that_turns_out_oversized_when_read_is_oversize(self):
        self.write(b"{}")
        os.read = lambda fd, n: b" " * (MAX_FRAGMENT_BYTES + 1)
        self.assertEqual(self.outcome(), ("handoff", "oversize"))

    def test_a_read_never_asks_for_more_than_one_byte_beyond_the_limit_and_assembles_chunks(self):
        self.write(b"x" * MAX_FRAGMENT_BYTES)
        asked = []

        def small_chunks(fd, n):
            asked.append(n)
            return self._read(fd, min(n, 4096))

        os.read = small_chunks
        stage, fragment = self.outcome()
        self.assertEqual(stage, "ok")
        self.assertEqual(len(fragment.raw), MAX_FRAGMENT_BYTES)
        self.assertLessEqual(max(asked), MAX_FRAGMENT_BYTES + 1)
        self.assertGreater(len(asked), 3)

    def test_a_read_that_keeps_returning_data_stops_at_the_bound(self):
        self.write(b"{}")
        asked = []

        def endless(fd, n):
            asked.append(n)
            return b"x" * n

        os.read = endless
        self.assertEqual(self.outcome(), ("handoff", "oversize"))
        self.assertEqual(sum(asked), MAX_FRAGMENT_BYTES + 1)

    # --- a file that changes while it is read: each of the three comparisons alone ------------------
    def changing(self, **override):
        calls = {"n": 0}

        def fstat(fd):
            info = self._fstat(fd)
            calls["n"] += 1
            if calls["n"] < 2 or not stat.S_ISREG(info.st_mode):
                return info
            fields = {
                "st_mode": info.st_mode,
                "st_size": info.st_size,
                "st_mtime_ns": info.st_mtime_ns,
                "st_ctime_ns": info.st_ctime_ns,
                "st_mtime": info.st_mtime,
            }
            for key, delta in override.items():
                fields[key] = fields[key] + delta
            return types.SimpleNamespace(**fields)

        os.fstat = fstat

    def test_a_changed_size_is_refused(self):
        self.write(b'{"a": 1}')
        self.changing(st_size=1)
        self.assertEqual(self.outcome(), ("handoff", "invalid"))

    def test_a_changed_modification_time_alone_is_refused(self):
        self.write(b'{"a": 1}')
        self.changing(st_mtime_ns=1)
        self.assertEqual(self.outcome(), ("handoff", "invalid"))

    def test_a_changed_change_time_alone_is_refused(self):
        self.write(b'{"a": 1}')
        self.changing(st_ctime_ns=1)
        self.assertEqual(self.outcome(), ("handoff", "invalid"))

    def test_nothing_changing_is_accepted_with_the_modification_time(self):
        path = self.write(b'{"a": 1}')
        stage, fragment = self.outcome()
        self.assertEqual((stage, fragment.raw), ("ok", b'{"a": 1}'))
        self.assertEqual(fragment.mtime, path.stat().st_mtime)

    def test_a_same_size_rewrite_that_puts_the_modification_time_back_is_refused(self):
        path = self.write(b'{"a": 1}')
        before = path.stat()

        def rewriting(fd, n):
            data = self._read(fd, n)
            path.write_bytes(b'{"a": 2}')
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            return data

        os.read = rewriting
        self.assertEqual(self.outcome(), ("handoff", "invalid"))

    # --- which kind of file -----------------------------------------------------------------------
    def test_links_pipes_and_directories_are_not_regular_files(self):
        (self.dir / "target").write_text("{}")
        (self.dir / "link.json").symlink_to(self.dir / "target")
        os.mkfifo(self.dir / "pipe.json")
        (self.dir / "dir.json").mkdir()
        for name in ("link.json", "pipe.json", "dir.json"):
            with self.subTest(name):
                self.assertEqual(self.outcome(name), ("handoff", "not-regular-file"))

    def test_the_limits_are_those_of_the_specification(self):
        self.assertEqual((fragments.MAX_FRAGMENT_BYTES, fragments.STALE_AFTER_S), (16 * 1024, 150))


if __name__ == "__main__":
    unittest.main()
