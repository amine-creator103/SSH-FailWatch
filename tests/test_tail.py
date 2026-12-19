import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ssh_failwatch.tail import follow_file


class FollowFileTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "auth.log"
        self.path.write_bytes(b"already present\n")
        self.sleep = self.enterContext(patch("ssh_failwatch.tail.sleep"))
        self.sleep.side_effect = self.on_wait
        self.next_write = None

    def on_wait(self, _):
        if self.next_write is None:
            self.fail("Unexpected wait for a log line")
        self.append(self.next_write)
        self.next_write = None

    def append(self, data):
        with self.path.open("ab") as log:
            log.write(data)

    def test_starts_at_end_and_waits_for_complete_lines(self):
        with follow_file(self.path) as lines:
            self.append(b"caf\xc3")
            self.next_write = b"\xa9\nnext\xff\n"
            self.assertEqual(next(lines), "café\n")
            self.assertEqual(next(lines), "next\ufffd\n")

    def test_rotation_with_a_gap_discards_incomplete_record(self):
        with follow_file(self.path) as lines:
            self.append(b"unfinished")
            self.path.rename(self.path.with_suffix(".old"))
            self.next_write = b"replacement\n"
            self.assertEqual(next(lines), "replacement\n")

    def test_truncated_log_restarts_at_beginning(self):
        with follow_file(self.path) as lines:
            self.path.write_bytes(b"new\n")
            self.assertEqual(next(lines), "new\n")

    def test_missing_file_raises_on_entry(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError), follow_file(self.path):
            self.fail("Missing log was accepted")
