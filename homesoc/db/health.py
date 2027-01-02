"""
Whether each source of logs is being collected, and detection works.

As in :mod:`homesoc.db.events`, nothing here commits; the caller owns
the transaction.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import List, NamedTuple, Optional

from homesoc.db import timefmt


class Source(NamedTuple):
    """Something logs are collected from."""

    collector: str   # also the platform of its events
    name: str


# Not a source of logs, but it can fail without anyone noticing just the
# same: one invalid rule stops all of them.
DETECTION = Source("detection", "detection")


def record_success(
    conn: sqlite3.Connection, source: Source, now: Optional[datetime] = None
) -> None:
    """
    Collecting from *source* worked, whether or not anything was new.

    If someone was told that it failed, the failure is kept until they
    have been told that it is over.
    """

    conn.execute(
        "INSERT INTO collector_health (collector, source, last_success_at) "
        "VALUES (?, ?, ?) ON CONFLICT (collector, source) DO UPDATE SET "
        "last_success_at = excluded.last_success_at, "
        "recovered_at = CASE WHEN told "
        "THEN COALESCE(recovered_at, excluded.last_success_at) END, "
        "failing_since = CASE WHEN told THEN failing_since END, "
        "problem = CASE WHEN told THEN problem END",
        (*source, timefmt.to_db(now or datetime.now(timezone.utc))),
    )


def record_failure(
    conn: sqlite3.Connection,
    source: Source,
    problem: str,
    now: Optional[datetime] = None,
) -> None:
    """Collecting from *source* failed."""

    conn.execute(
        "INSERT INTO collector_health (collector, source, failing_since, problem) "
        "VALUES (?, ?, ?, ?) ON CONFLICT (collector, source) DO UPDATE SET "
        "failing_since = COALESCE(failing_since, excluded.failing_since), "
        "problem = excluded.problem, recovered_at = NULL",
        (*source, timefmt.to_db(now or datetime.now(timezone.utc)), problem),
    )


def get(conn: sqlite3.Connection, source: Source) -> Optional[sqlite3.Row]:
    """What is known about *source*, or None if it was never tried."""

    return conn.execute(
        "SELECT * FROM collector_health WHERE collector = ? AND source = ?", source
    ).fetchone()


def is_failing(row: sqlite3.Row) -> bool:
    return row["failing_since"] is not None and row["recovered_at"] is None


def failing(conn: sqlite3.Connection, sources: List[Source]) -> List[sqlite3.Row]:
    """Those of *sources* that did not work the last time."""

    rows = [get(conn, source) for source in sources]

    return [row for row in rows if row is not None and is_failing(row)]


def newest_event(conn: sqlite3.Connection, source: Source) -> Optional[str]:
    """When the latest stored event of this platform happened."""

    return conn.execute(
        "SELECT MAX(timestamp) FROM events WHERE platform = ?", (source.collector,)
    ).fetchone()[0]


# =============================================
# NOTIFICATIONS
# =============================================


def pending(
    conn: sqlite3.Connection,
    sources: List[Source],
    patience: timedelta,
    now: Optional[datetime] = None,
) -> List[sqlite3.Row]:
    """
    Sources to tell someone about: failing for at least *patience*, or
    working again after they were told.
    """

    limit = timefmt.to_db((now or datetime.now(timezone.utc)) - patience)

    rows = [row for row in (get(conn, source) for source in sources) if row]

    return [
        row
        for row in rows
        if row["recovered_at"]
        or (is_failing(row) and not row["told"] and row["failing_since"] <= limit)
    ]


def mark_told(conn: sqlite3.Connection, rows: List[sqlite3.Row]) -> None:
    """Remember that *rows*, as they were when read, were delivered."""

    for row in rows:

        key = (row["collector"], row["source"], row["failing_since"])

        if row["recovered_at"]:

            # Unless it started failing again in the meantime.

            conn.execute(
                "UPDATE collector_health SET told = 0, failing_since = NULL, "
                "problem = NULL, recovered_at = NULL "
                "WHERE collector = ? AND source = ? AND failing_since = ? "
                "AND recovered_at IS NOT NULL",
                key,
            )

        else:
            conn.execute(
                "UPDATE collector_health SET told = 1 "
                "WHERE collector = ? AND source = ? AND failing_since = ?",
                key,
            )
