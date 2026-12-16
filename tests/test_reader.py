import tempfile
import unittest
from pathlib import Path

from rastroforge.reader import read_csv_events

HEADER = "event_id,timestamp,username,source_ip,action\n"


class ReaderTests(unittest.TestCase):
    def load(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.csv"
            path.write_text(content, encoding="utf-8")
            return read_csv_events(path)

    def test_valid_row(self):
        rows = self.load(HEADER + "1,2026-11-27T14:00:00Z,ana,192.0.2.10,login_failed\n")
        self.assertEqual(rows[0].username, "ana")
        self.assertEqual(rows[0].timestamp.utcoffset().total_seconds(), 0)

    def test_missing_header_column(self):
        with self.assertRaisesRegex(ValueError, "missing required columns"):
            self.load("event_id,timestamp,username\n")

    def test_invalid_ip(self):
        with self.assertRaisesRegex(ValueError, "Invalid CSV row 2"):
            self.load(HEADER + "1,2026-11-27T14:00:00Z,ana,invalid-ip,login_failed\n")

    def test_timestamp_without_timezone(self):
        with self.assertRaisesRegex(ValueError, "timezone"):
            self.load(HEADER + "1,2026-11-27T14:00:00,ana,192.0.2.10,login_failed\n")

    def test_empty_header(self):
        with self.assertRaisesRegex(ValueError, "empty"):
            self.load("")

    def test_ipv6_is_canonicalized(self):
        rows = self.load(
            HEADER + "1,2026-11-27T14:00:00Z,ana,2001:0db8:0000:0000::1,login_failed\n"
        )
        self.assertEqual(rows[0].source_ip, "2001:db8::1")


if __name__ == "__main__":
    unittest.main()
