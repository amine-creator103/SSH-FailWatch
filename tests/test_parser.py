import unittest
from datetime import UTC, datetime

from ssh_failwatch.parser import FailedLogin, parse_failures


class ParserTests(unittest.TestCase):
    def test_syslog_year_rollover(self):
        lines = [
            "Dec 31 23:59:59 host sshd[41]: Failed password for invalid user test "
            "from 192.0.2.7 port 5555 ssh2\n",
            "Jan  1 00:00:01 host sshd[42]: Failed password for demo "
            "from 192.0.2.7 port 5556\n",
        ]
        expected = [
            FailedLogin(datetime(2023, 12, 31, 23, 59, 59, tzinfo=UTC), "192.0.2.7"),
            FailedLogin(datetime(2024, 1, 1, 0, 0, 1, tzinfo=UTC), "192.0.2.7"),
        ]
        self.assertEqual(list(parse_failures(lines, year=2023)), expected)

    def test_offset_and_ipv6_normalization(self):
        line = (
            "2024-03-01T00:10:30.125+01:00 node-1 sshd-session[21]: "
            "Failed publickey for demo from 2001:0DB8:0:0::1 port 4242 ssh2"
        )
        (event,) = parse_failures([line], year=2022)
        self.assertEqual(event.timestamp.isoformat(), "2024-02-29T23:10:30.125000+00:00")
        self.assertEqual(event.ip, "2001:db8::1")

    def test_utc_and_naive_iso_with_mapped_ipv4(self):
        for stamp in ("2024-01-01T01:00:00Z", "2024-01-01 01:00:00"):
            with self.subTest(stamp=stamp):
                line = (
                    f"{stamp} sshd: Failed keyboard-interactive/pam for demo "
                    "from ::ffff:192.0.2.7 port 5555 ssh2"
                )
                expected = FailedLogin(datetime(2024, 1, 1, 1, tzinfo=UTC), "192.0.2.7")
                self.assertEqual(list(parse_failures([line], year=2023)), [expected])

    def test_ignores_unrelated_records_and_invalid_fields(self):
        prefix = "Feb 29 10:00:00 host "
        message = "sshd[1]: Failed password for demo from 192.0.2.7 port 5555"
        valid = prefix + message
        lines = [
            "",
            prefix + "app: " + message,
            prefix + "sshd[1]: pam_unix(sshd:auth): authentication failure",
            valid.replace("Failed", "Accepted"),
            valid.replace("192.0.2.7", "192.0.2.300"),
            valid.replace("192.0.2.7", "2001::db8::1"),
            valid.replace("Feb 29", "Feb 30"),
            valid.replace("10:00", "24:00"),
            valid.replace("5555", "65536"),
            valid.replace("5555", "22abc"),
            valid,
        ]
        expected = FailedLogin(datetime(2024, 2, 29, 10, tzinfo=UTC), "192.0.2.7")
        self.assertEqual(list(parse_failures(lines, year=2024)), [expected])
