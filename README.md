# SSH-FailWatch

SSH-FailWatch scans or follows a local OpenSSH log. It flags any source IP with **5 or more failed logins in a rolling 5-minute window**. Both limits are configurable. It runs offline with Python 3.11 or newer and the standard library.

## Quick start

Run from the repository root. The included log contains only synthetic events and documentation IP addresses.

```sh
python3 -m ssh_failwatch samples/auth.log --year 2026
```

```text
SSH-FailWatch | 5+ failures in 5 min
Failed logins: 10 | Flagged IPs: 1

IP address  Count  First seen (UTC)             Last seen (UTC)
192.0.2.42      5  2026-01-15T10:00:00Z         2026-01-15T10:05:00Z
```

The sample contains six failures from `192.0.2.42`. Five fall within the same five minutes, including one exactly at the boundary. The sixth arrives eleven minutes later. Three failures from `2001:db8::8` appear in the report if you lower the threshold to three.

## Usage

```sh
# Scan a readable local log
python3 -m ssh_failwatch /var/log/auth.log

# Flag at least three failures within three minutes, reading from stdin
python3 -m ssh_failwatch - --threshold 3 --window-minutes 3 < samples/auth.log

# Produce machine-readable output
python3 -m ssh_failwatch samples/auth.log --year 2026 --json
```

```json
{
  "threshold": 5,
  "window_minutes": 5,
  "failed_logins": 10,
  "alerts": [
    {
      "ip": "192.0.2.42",
      "count": 5,
      "first_seen": "2026-01-15T10:00:00Z",
      "last_seen": "2026-01-15T10:05:00Z"
    }
  ]
}
```

| Argument | Meaning | Default |
| --- | --- | --- |
| `log` | Local text file or `-` for standard input | Required |
| `--threshold N` | Minimum failures from one IP, positive integer | 5 |
| `--window-minutes N` | Inclusive rolling interval in whole minutes, positive integer | 5 |
| `--year YYYY` | Starting year for timestamps without a year | Current UTC year |
| `--follow` | Monitor new failures and print alerts as they occur | Scan once |
| `--json` | Emit a JSON report or one JSON object per live alert | Terminal output |

A completed scan exits with `0`, including when alerts are present. Check the JSON `alerts` array in automation. Input errors exit with `1` and invalid arguments with `2`. Diagnostics go to standard error.

## Real-time monitoring

```sh
# Watch a readable file for new logins
python3 -m ssh_failwatch /var/log/auth.log --follow

# Send live alerts to a pipeline as newline-delimited JSON
python3 -m ssh_failwatch /var/log/auth.log --follow --threshold 3 --window-minutes 2 --json

# Replay the synthetic sample through the live detector
python3 -m ssh_failwatch - --follow --json --year 2026 < samples/auth.log
```

For a file, `--follow` starts at the end and processes complete lines appended after startup. For `-`, it reads standard input from the first line until EOF. Press **Ctrl+C** to stop cleanly. The startup message goes to standard error, leaving standard output for alerts.

The replay above produces one JSON line.

```json
{"ip":"192.0.2.42","count":5,"first_seen":"2026-01-15T10:00:00Z","last_seen":"2026-01-15T10:05:00Z"}
```

The fifth failure triggers an immediate alert. Further failures from that IP produce no additional output while its count stays at or above five. Once the count drops below five, another crossing triggers a new alert. The same rule applies to custom thresholds.

Live windows use the latest failure timestamp in the stream. Late records still count if they fall inside that window. Restarting the monitor clears its history.

## How detection works

1. **Read** — `ssh_failwatch/tail.py` polls a followed file every 200 ms. It reads a replacement file from the beginning after rotation and rewinds if the file shrinks. A file truncated and refilled past the old offset between polls can lose records.
2. **Parse** — `ssh_failwatch/parser.py` extracts the timestamp and validated IPv4 or IPv6 address from each matching failure. IPv4-mapped IPv6 addresses count toward the corresponding IPv4 address.
3. **Detect** — `ssh_failwatch/detector.py` counts failures in an inclusive rolling window for each IP. A batch scan sorts all failure timestamps and reports the busiest qualifying window per IP, keeping the earliest in a tie. Live monitoring keeps at most the configured threshold of timestamps per IP and periodically removes inactive addresses.
4. **Report** — `ssh_failwatch/__main__.py` orders batch results by descending count, then IP. Live alerts are flushed individually in detection order. Both modes report the timestamps of the first and last failures in the window.

An alert indicates repeated failures and warrants review. The tool takes no action against the source.

## Input and privacy

- Supported records include `sshd` and `sshd-session` failures for password, public key, and keyboard-interactive authentication, including invalid users. The parser expects a single-token username, a numeric source address and a valid source port. It skips unrelated lines, malformed entries, successful logins and separate PAM messages.
- ISO 8601 timestamps with offsets are converted to UTC. Timestamps without offsets are treated as UTC. For classic English syslog, supply the year of the first failure with `--year` and keep records in chronological order across year boundaries. A December-to-January transition advances the year.
- Each matching line counts once. Avoid feeding overlapping copies of rotated logs into the same scan.
- Keep real logs and reports outside the checkout. Reports include source IPs and timestamps. The tracked sample is synthetic and should never be replaced with production data.

## Tests

```sh
python3 -m unittest discover -v
```

GitHub Actions runs the suite on Python 3.11 through 3.14 for pushes and pull requests to `main`.

## License

[MIT](LICENSE)
