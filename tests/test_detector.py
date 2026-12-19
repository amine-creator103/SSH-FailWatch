import unittest
from datetime import UTC, datetime, timedelta

from ssh_failwatch.detector import Alert, detect, live_alerts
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


class LiveAlertTests(unittest.TestCase):
    def test_inclusive_boundary_then_suppression_and_rearming(self):
        events = failures(0, 100, 200, 250, 300, 300, 301, 501, 502)
        alerts = list(live_alerts(events))
        self.assertEqual(alerts, [
            Alert(IP, 5, START, START + timedelta(seconds=300)),
            Alert(IP, 5, START + timedelta(seconds=250), START + timedelta(seconds=501)),
        ])

    def test_custom_window_and_independent_addresses(self):
        other = "2001:db8::8"
        events = failures(0) + failures(20, ip=other) + failures(61)
        events += failures(80, ip=other) + failures(81)
        alerts = list(live_alerts(events, threshold=2, window_minutes=1))
        self.assertEqual(alerts, [
            Alert(other, 2, START + timedelta(seconds=20), START + timedelta(seconds=80)),
            Alert(IP, 2, START + timedelta(seconds=61), START + timedelta(seconds=81)),
        ])

    def test_late_records_only_count_inside_the_current_window(self):
        events = failures(0, 500, 10, 400)
        self.assertEqual(list(live_alerts(events, threshold=2)), [
            Alert(IP, 2, START + timedelta(seconds=400), START + timedelta(seconds=500))
        ])

    def test_an_expired_ip_starts_over(self):
        events = failures(0, 0, 1, 302, 302)
        alerts = list(live_alerts(events, threshold=2))
        self.assertEqual([alert.last_seen for alert in alerts], [
            START, START + timedelta(seconds=302)
        ])
