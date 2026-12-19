"""Find the busiest rolling window for each source address."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from .parser import FailedLogin


@dataclass(frozen=True)
class Alert:
    ip: str
    count: int
    first_seen: datetime
    last_seen: datetime


@dataclass(frozen=True)
class Report:
    threshold: int
    window_minutes: int
    failed_logins: int
    alerts: list[Alert]


def detect(
    failures: Iterable[FailedLogin], *, threshold: int = 5, window_minutes: int = 5
) -> Report:
    """Report one peak per IP, keeping the earliest window in a tie."""
    if threshold < 1 or window_minutes < 1:
        raise ValueError("threshold and window_minutes must be positive")

    by_ip: dict[str, list[datetime]] = defaultdict(list)
    for failure in failures:
        by_ip[failure.ip].append(failure.timestamp)

    alerts = []
    window_seconds = window_minutes * 60
    for ip, times in by_ip.items():
        if len(times) < threshold:
            continue
        times.sort()
        left = peak = 0
        for right, end in enumerate(times):
            # A failure exactly one window old still counts.
            while (end - times[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count > peak:
                peak = count
                first, last = times[left], end
        if peak >= threshold:
            alerts.append(Alert(ip, peak, first, last))

    alerts.sort(key=lambda alert: (-alert.count, alert.ip))
    return Report(threshold, window_minutes, sum(map(len, by_ip.values())), alerts)
