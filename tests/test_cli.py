import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = "samples/auth.log"


def run_cli(*args, stdin=""):
    return subprocess.run(
        [sys.executable, "-m", "ssh_failwatch", *args],
        cwd=ROOT, input=stdin, text=True, capture_output=True,
    )


class CliTests(unittest.TestCase):
    def test_sample_terminal_report(self):
        result = run_cli(SAMPLE, "--year", "2026")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Failed logins: 10 | Flagged IPs: 1", result.stdout)
        self.assertIn("192.0.2.42", result.stdout)
        self.assertIn("2026-01-15T10:05:00Z", result.stdout)
        self.assertNotIn("guest", result.stdout)
        self.assertNotIn("2001:db8::8", result.stdout)

    def test_custom_json_report_from_stdin(self):
        result = run_cli(
            "-", "--threshold", "3", "--window-minutes", "3", "--json", "--year", "2026",
            stdin=(ROOT / SAMPLE).read_text(encoding="utf-8"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "threshold": 3,
            "window_minutes": 3,
            "failed_logins": 10,
            "alerts": [
                {"ip": "192.0.2.42", "count": 3,
                 "first_seen": "2026-01-15T10:00:00Z", "last_seen": "2026-01-15T10:02:10Z"},
                {"ip": "2001:db8::8", "count": 3,
                 "first_seen": "2026-01-15T10:01:33Z", "last_seen": "2026-01-15T10:04:05Z"},
            ],
        })

    def test_empty_input(self):
        result = run_cli("-", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["failed_logins"], 0)
        self.assertEqual(report["alerts"], [])

    def test_invalid_arguments(self):
        for option, value in (("--threshold", "0"), ("--window-minutes", "-1"), ("--year", "10000")):
            with self.subTest(option=option):
                result = run_cli("-", option, value)
                self.assertEqual(result.returncode, 2)
                self.assertIn(option, result.stderr)
                self.assertFalse(result.stdout)

    def test_missing_log_fails_without_traceback(self):
        result = run_cli("samples/missing.log", "--json")
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing.log", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(result.stdout)
