"""Detect SSH failure bursts in batch scans and live streams."""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from heapq import heappop, heappush, heappushpop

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


def _window_seconds(threshold: int, window_minutes: int) -> int:
    if threshold < 1 or window_minutes < 1:
        raise ValueError("threshold and window_minutes must be positive")
    return window_minutes * 60


def detect(
    failures: Iterable[FailedLogin], *, threshold: int = 5, window_minutes: int = 5
) -> Report:
    """Report one peak per IP, keeping the earliest window in a tie."""
    window_seconds = _window_seconds(threshold, window_minutes)

    by_ip: dict[str, list[datetime]] = defaultdict(list)
    for failure in failures:
        by_ip[failure.ip].append(failure.timestamp)

    alerts = []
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


def live_alerts(
    failures: Iterable[FailedLogin], *, threshold: int = 5, window_minutes: int = 5
) -> Iterator[Alert]:
    """Emit one alert each time an IP crosses the threshold from below."""
    window_seconds = _window_seconds(threshold, window_minutes)
    recent: dict[str, list[datetime]] = {}
    latest = last_cleanup = None

    for failure in failures:
        stamp, ip = failure.timestamp, failure.ip
        latest = stamp if latest is None else max(latest, stamp)
        if (latest - stamp).total_seconds() > window_seconds:
            continue  # A late record cannot reopen an expired window.

        # Sweep idle addresses once per window, even if they never appear again.
        if last_cleanup is None or (latest - last_cleanup).total_seconds() > window_seconds:
            recent = {
                key: times for key, times in recent.items()
                if (latest - max(times)).total_seconds() <= window_seconds
            }
            last_cleanup = latest

        times = recent.setdefault(ip, [])
        while times and (latest - times[0]).total_seconds() > window_seconds:
            heappop(times)

        # Only the newest threshold timestamps can affect the next crossing.
        if len(times) == threshold:
            heappushpop(times, stamp)
            continue
        heappush(times, stamp)
        if len(times) == threshold:
            yield Alert(ip, threshold, times[0], max(times))
