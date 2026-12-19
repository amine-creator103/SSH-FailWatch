"""Command-line interface and report formatting."""

import argparse
import json
import sys
from collections.abc import Iterable
from contextlib import nullcontext
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from .detector import Alert, Report, detect, live_alerts
from .parser import parse_failures
from .tail import follow_file


def timestamp(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def terminal_report(report: Report) -> str:
    lines = [
        f"SSH-FailWatch | {report.threshold}+ failures in {report.window_minutes} min",
        f"Failed logins: {report.failed_logins} | Flagged IPs: {len(report.alerts)}",
    ]
    if report.alerts:
        width = max(10, max(len(alert.ip) for alert in report.alerts))
        lines.append(f"\n{'IP address':<{width}}  Count  {'First seen (UTC)':<27}  Last seen (UTC)")
        for alert in report.alerts:
            lines.append(
                f"{alert.ip:<{width}}  {alert.count:>5}  "
                f"{timestamp(alert.first_seen):<27}  {timestamp(alert.last_seen)}"
            )
    return "\n".join(lines)


def stream_alerts(alerts: Iterable[Alert], *, as_json: bool) -> None:
    print("Following SSH log. Press Ctrl+C to stop.", file=sys.stderr, flush=True)
    for alert in alerts:
        if as_json:
            line = json.dumps(asdict(alert), default=timestamp)
        else:
            line = (
                f"ALERT {alert.ip} | {alert.count} failures | "
                f"{timestamp(alert.first_seen)} to {timestamp(alert.last_seen)}"
            )
        print(line, flush=True)


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m ssh_failwatch",
        description="Find repeated SSH login failures by source IP in a local log.",
    )
    parser.add_argument("log", help="path to an OpenSSH authentication log, or - for stdin")
    parser.add_argument(
        "--threshold", type=positive_int, default=5,
        help="minimum failures per IP (default: 5)",
    )
    parser.add_argument(
        "--window-minutes", type=positive_int, default=5,
        help="rolling window in minutes (default: 5)",
    )
    parser.add_argument(
        "--year", type=positive_int, default=datetime.now(UTC).year,
        help="starting year for classic syslog entries (default: current UTC year)",
    )
    parser.add_argument(
        "--follow", action="store_true",
        help="monitor new lines until interrupted, or read stdin until EOF",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="write a JSON report, or one JSON object per alert with --follow",
    )
    args = parser.parse_args()
    if args.year > 9999:
        parser.error("--year must be between 1 and 9999")

    try:
        if args.log == "-":
            source = nullcontext(sys.stdin)
        elif args.follow:
            source = follow_file(Path(args.log))
        else:
            source = Path(args.log).open(encoding="utf-8", errors="replace")

        with source as lines:
            failures = parse_failures(lines, year=args.year)
            settings = dict(threshold=args.threshold, window_minutes=args.window_minutes)
            if args.follow:
                stream_alerts(live_alerts(failures, **settings), as_json=args.json)
                return 0
            report = detect(failures, **settings)
    except KeyboardInterrupt:
        return 0 if args.follow else 130
    except OSError as error:
        print(f"{parser.prog}: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(asdict(report), default=timestamp, indent=2))
    else:
        print(terminal_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
