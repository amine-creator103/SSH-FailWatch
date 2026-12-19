"""Extract only timestamps and source addresses from OpenSSH failures."""

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address

_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_FAILURE = re.compile(
    r"^(?:(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d)"
    r"|(?P<iso>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d"
    r"(?:\.\d+)?(?:Z|[+-]\d\d:?[0-5]\d)?))"
    r"\s+(?:[\w.-]+\s+)?sshd(?:-session)?(?:\[\d+\])?:\s+"
    r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?\S+ from (?P<ip>[a-fA-F0-9:.]+) "
    r"port (?P<port>\d{1,5})(?=\s|$)"
)


@dataclass(frozen=True, slots=True)
class FailedLogin:
    timestamp: datetime
    ip: str


def parse_failures(lines: Iterable[str], *, year: int) -> Iterator[FailedLogin]:
    """Read syslog in order, using UTC for timestamps without an offset.

    The first yearless failure uses the supplied year. A transition from
    December to January between yearless failures advances that year.
    """
    previous_month = None
    for line in lines:
        match = _FAILURE.match(line)
        if not match or not 1 <= int(match["port"]) <= 65535:
            continue

        try:
            address = ip_address(match["ip"])
            if isinstance(address, IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped

            if match["iso"]:
                timestamp = datetime.fromisoformat(match["iso"])
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=UTC)
                timestamp = timestamp.astimezone(UTC)
            else:
                month = _MONTHS.index(match["month"]) + 1
                event_year = year + 1 if previous_month == 12 and month == 1 else year
                hour, minute, second = map(int, match["time"].split(":"))
                timestamp = datetime(
                    event_year, month, int(match["day"]), hour, minute, second, tzinfo=UTC
                )
                year, previous_month = timestamp.year, month
        except (ValueError, OverflowError):
            # Skip malformed addresses, impossible dates and out-of-range offsets.
            continue

        yield FailedLogin(timestamp, str(address))
