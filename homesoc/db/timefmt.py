"""
Timestamp storage format for the database.

Every timestamp column holds one canonical string::

    2026-11-04T15:00:00.000000Z

UTC, always microsecond precision, always a ``Z`` suffix, always 27
characters. The point of the rigidity is that **string order is
chronological order**: SQLite compares TEXT bytewise, so a fixed-width
format lets ``ORDER BY timestamp``, ``BETWEEN`` and index range scans
work with no date functions. ``datetime.isoformat()`` cannot promise
that -- it drops the fractional part when it is zero, so two values
from the same second can differ in length.

The migrations back this up with a CHECK constraint, so a value in any
other shape is rejected at INSERT time instead of silently sorting
wrong.
"""

from __future__ import annotations

from datetime import datetime, timezone

TIMESTAMP_LENGTH = 27

_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def to_db(value: datetime) -> str:
    """
    Canonical database string for *value*.

    A naive datetime is rejected rather than assumed to be UTC, for the
    same reason ``Event.create`` rejects one: a silently mislabelled
    time only shows up once it crosses a timezone boundary.
    """

    if value.tzinfo is None:
        raise ValueError(
            "to_db() requires a timezone-aware datetime; attach a "
            "timezone before storing"
        )

    return value.astimezone(timezone.utc).strftime(_FORMAT)


def from_db(text: str) -> datetime:
    """Parse a canonical database string back to an aware UTC datetime."""

    return datetime.strptime(text, _FORMAT).replace(tzinfo=timezone.utc)


def utc_now_db() -> str:
    """The current time in canonical form."""

    return to_db(datetime.now(timezone.utc))
