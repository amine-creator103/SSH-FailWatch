import json
import os
import select
import signal
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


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

    def test_follow_stdin_streams_json_lines_until_eof(self):
        result = run_cli(
            "-", "--follow", "--json", "--threshold", "3", "--window-minutes", "3",
            "--year", "2026", stdin=(ROOT / SAMPLE).read_text(encoding="utf-8"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        alerts = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([(a["ip"], a["count"], a["last_seen"]) for a in alerts], [
            ("192.0.2.42", 3, "2026-01-15T10:02:10Z"),
            ("2001:db8::8", 3, "2026-01-15T10:04:05Z"),
            ("192.0.2.42", 3, "2026-01-15T10:05:00Z"),
        ])

    def test_follow_terminal_only_prints_alerts(self):
        result = run_cli("-", "--follow", stdin=(ROOT / SAMPLE).read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        self.assertIn("ALERT 192.0.2.42 | 5 failures", result.stdout)
        self.assertNotIn("guest", result.stdout)

    @unittest.skipUnless(os.name == "posix", "Requires POSIX pipes and SIGINT")
    def test_follow_file_flushes_before_exit_and_stops_on_interrupt(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "auth.log"
        path.write_bytes((ROOT / SAMPLE).read_bytes())
        command = [sys.executable, "-m", "ssh_failwatch", str(path), "--follow", "--json"]
        with subprocess.Popen(
            command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ) as process:
            try:
                # Wait for the file to be open at EOF before appending.
                self.assertTrue(select.select([process.stderr], [], [], 5)[0])
                self.assertIn("Following", process.stderr.readline())
                with path.open("a", encoding="utf-8") as stream:
                    stream.write(
                        "Jan 15 10:17:00 demo sshd: Failed password for user "
                        "from 203.0.113.7 port 40000 ssh2\n" * 5
                    )
                self.assertTrue(select.select([process.stdout], [], [], 5)[0])
                alert = json.loads(process.stdout.readline())
                self.assertEqual((alert["ip"], alert["count"]), ("203.0.113.7", 5))
                process.send_signal(signal.SIGINT)
                self.assertEqual(process.wait(timeout=5), 0)
                self.assertEqual(process.stderr.read(), "")
            finally:
                if process.poll() is None:
                    process.kill()
