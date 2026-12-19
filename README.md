# SSH-FailWatch

SSH-FailWatch scans a local OpenSSH log and flags any source IP with **5 or more failed logins in a rolling 5-minute window**. Both limits are configurable. It runs offline with Python 3.11 or newer and the standard library.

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
| `--json` | Emit JSON on standard output | Terminal report |

A completed scan exits with `0`, including when alerts are present. Check the JSON `alerts` array in automation. Input errors exit with `1` and invalid arguments with `2`. Diagnostics go to standard error.

## How detection works

1. **Parse** — `ssh_failwatch/parser.py` extracts the timestamp and validated IPv4 or IPv6 address from each matching failure. IPv4-mapped IPv6 addresses count toward the corresponding IPv4 address.
2. **Detect** — `ssh_failwatch/detector.py` groups timestamps by IP, sorts them, and advances a rolling window one failure at a time. Each IP gets one alert for its busiest qualifying window. Ties keep the earliest window.
3. **Report** — `ssh_failwatch/__main__.py` prints totals and alerts ordered by descending count, then IP. The first and last timestamps refer to actual failures in the reported window.

This is a batch scan. It retains failure timestamps in memory until it produces the report. An alert indicates repeated failures and warrants review. The tool takes no action against the source.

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
