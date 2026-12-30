"""
Reading log lines and network addresses.

Part of almost every authentication log line is chosen by whoever is
trying to log in: the account name, which can be nearly any text. So a
line is taken apart by its structure (time, host, process, message), and
messages are matched from their first character to their last. Looking
for a phrase anywhere in a line would let someone log in as the user
``Accepted password for root from 192.0.2.1`` and have that reported as
a successful login.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import NamedTuple, Optional


# =============================================
# NETWORK
# =============================================

SCOPE_PUBLIC = "public"
SCOPE_PRIVATE = "private"


def _parse_ip(value: Optional[str]):

    try:
        parsed = ipaddress.ip_address(value or "")

    except ValueError:
        return None

    # An IPv4 client on a dual-stack socket appears as ::ffff:192.0.2.1.

    return getattr(parsed, "ipv4_mapped", None) or parsed


def valid_ip(value: Optional[str]) -> Optional[str]:
    """*value* in its usual form if it is an IPv4 or IPv6 address, or None."""

    parsed = _parse_ip(value)

    return None if parsed is None else str(parsed)


def scope_of(address: Optional[str]) -> Optional[str]:
    """
    Whether an address is reachable over the internet.

    Everything that is not (home networks, loopback, link-local) counts
    as private. None if there is no address, or it is not one.
    """

    parsed = _parse_ip(address)

    if parsed is None:
        return None

    return SCOPE_PUBLIC if parsed.is_global else SCOPE_PRIVATE


# =============================================
# LINUX TIMESTAMPS
# =============================================
#
# auth.log starts each line with an RFC3339 time or a traditional syslog
# one, depending on how rsyslog is configured. v1.0 handled only the
# first, so correlation silently found nothing on other hosts (roadmap
# defect D5).

_TS_RFC3339 = (
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})"
)

_TS_SYSLOG = r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"

LINUX_TS_RFC3339 = re.compile(_TS_RFC3339)

LINUX_TS_SYSLOG = re.compile(_TS_SYSLOG)

_FRACTION = re.compile(r"\.(\d+)")


def _from_iso(text: str) -> Optional[datetime]:
    """
    RFC3339 text as a datetime.

    Before Python 3.11, fromisoformat accepts neither ``Z`` nor a
    fraction that isn't exactly three or six digits.
    """

    text = text.replace("Z", "+00:00")

    text = _FRACTION.sub(lambda found: f".{found[1][:6]:0<6}", text)

    try:
        return datetime.fromisoformat(text)

    except ValueError:
        return None


def parse_linux_timestamp(
    line: str, assume_year: Optional[int] = None
) -> Optional[datetime]:
    """
    Timestamp at the start of an auth.log line, as aware UTC.

    Traditional syslog (``Sep  7 04:11:02``) carries no year and no
    timezone: the year is taken from *assume_year* or the current year,
    and the time is treated as local to this host, which is what rsyslog
    writes.
    """

    match = LINUX_TS_RFC3339.match(line or "")

    if match:
        parsed = _from_iso(match[0])

        return None if parsed is None else parsed.astimezone(timezone.utc)

    match = LINUX_TS_SYSLOG.match(line or "")

    if match:

        year = assume_year or datetime.now().year

        try:
            parsed = datetime.strptime(
                f"{year} {match[0]}", "%Y %b %d %H:%M:%S"
            )

        except ValueError:
            return None

        return parsed.astimezone().astimezone(timezone.utc)

    return None


# =============================================
# LINUX LINES
# =============================================

_LINE = re.compile(
    rf"(?:{_TS_RFC3339}|{_TS_SYSLOG})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+)(?:\[\d+\])?:\s+"
    r"(?P<message>.*)"
)

_REPEATED = re.compile(
    r"message repeated (?P<times>\d+) times: \[ (?P<message>.*)\]"
)

# Each repeat becomes an event. No real line comes close to this; it only
# keeps a damaged or forged one from filling the database.

MAX_REPEATS = 10_000


class LinuxLine(NamedTuple):
    """An auth.log line, taken apart."""

    host: str
    process: str
    message: str
    times: int  # how many times this message was logged


def parse_linux_line(line: str) -> Optional[LinuxLine]:
    """
    The parts of an auth.log line, or None if it isn't one.

    rsyslog can shorten identical messages in a row to ``message
    repeated 3 times: [ ... ]``. That is unwrapped here, with the number
    kept in ``times``.
    """

    match = _LINE.fullmatch(line.strip())

    if match is None:
        return None

    message, times = match["message"], 1

    repeated = _REPEATED.fullmatch(message)

    if repeated:
        message = repeated["message"]
        times = max(1, min(int(repeated["times"][:9]), MAX_REPEATS))

    return LinuxLine(match["host"], match["process"], message, times)
