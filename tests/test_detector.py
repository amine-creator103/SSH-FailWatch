import unittest
from datetime import UTC, datetime, timedelta

from ssh_failwatch.detector import Alert, detect
from ssh_failwatch.parser import FailedLogin


START = datetime(2026, 1, 15, 10, tzinfo=UTC)
IP = "192.0.2.42"


def failures(*seconds, ip=IP):
    return [FailedLogin(START + timedelta(seconds=t), ip) for t in seconds]


class DetectorTests(unittest.TestCase):
    def test_fifth_failure_exactly_at_boundary_counts(self):
        report = detect(failures(0, 50, 100, 150, 300))
        self.assertEqual(report.alerts, [Alert(IP, 5, START, START + timedelta(minutes=5))])

    def test_expired_failure_is_excluded(self):
        report = detect(failures(0, 50, 100, 150, 300.000001))
        self.assertEqual(report.alerts, [])

    def test_rolling_window_finds_unsorted_burst_across_clock_boundary(self):
        report = detect(failures(302, 0, 301, 295, 303, 296))
        self.assertEqual(report.failed_logins, 6)
        self.assertEqual(report.alerts, [
            Alert(IP, 5, START + timedelta(seconds=295), START + timedelta(seconds=303))
        ])

    def test_different_addresses_do_not_combine(self):
        events = failures(0, 1, 2, 3) + failures(2, 3, ip="2001:db8::1")
        self.assertEqual(detect(events).alerts, [])

    def test_peak_per_ip_with_earliest_tie_and_same_second_failures(self):
        events = failures(0, 10, 80, 81, 81, 200, 201, 202)
        events += failures(10, 10, 10, 10, ip="2001:db8::1")
        report = detect(events, threshold=2, window_minutes=1)
        self.assertEqual(report.alerts, [
            Alert("2001:db8::1", 4, START + timedelta(seconds=10), START + timedelta(seconds=10)),
            Alert(IP, 3, START + timedelta(seconds=80), START + timedelta(seconds=81)),
        ])

    def test_rejects_nonpositive_settings(self):
        for options in ({"threshold": 0}, {"window_minutes": -1}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                detect([], **options)
