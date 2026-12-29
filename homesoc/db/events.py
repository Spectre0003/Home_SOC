"""
Storing and querying normalized events.

Every function takes an open connection and none of them commits:
the caller owns the transaction, because ingest needs a file's events
and its ``collected_files`` row to land together or not at all.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Iterable, List, NamedTuple, Optional, Sequence

from homesoc.db import timefmt
from homesoc.parse.event import (
    Event,
    EventInfo,
    SourceInfo,
    UserInfo,
    compute_event_id,
)


OBSERVED_SUDO_COMMAND = "sudo_command"
OBSERVED_PRIVILEGED_LOGON = "privileged_logon"


class Observation(NamedTuple):
    """A counted log entry that is not an authentication outcome."""

    timestamp: datetime
    platform: str
    kind: str
    raw: str


# =============================================
# WRITING
# =============================================


def insert_events(conn: sqlite3.Connection, events: Iterable[Event]) -> int:
    """
    Store events, ignoring any already present. Returns how many were new.

    ``ON CONFLICT (event_id) DO NOTHING`` rather than ``INSERT OR
    IGNORE``: the latter also swallows NOT NULL and CHECK violations, so
    a malformed event would vanish instead of raising.
    """

    now = timefmt.utc_now_db()

    before = conn.total_changes

    conn.executemany(
        "INSERT INTO events (event_id, timestamp, platform, host, category, "
        "action, outcome, user_name, source_ip, logon_type, status, "
        "sub_status, raw, ingested_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (event_id) DO NOTHING",
        (
            (
                event.event_id,
                timefmt.to_db(event.timestamp),
                event.platform,
                event.host,
                event.event.category,
                event.event.action,
                event.event.outcome,
                event.user.name,
                event.source.ip,
                event.logon_type,
                event.status,
                event.sub_status,
                event.raw,
                now,
            )
            for event in events
        ),
    )

    return conn.total_changes - before


def insert_observations(
    conn: sqlite3.Connection, observations: Iterable[Observation]
) -> int:
    """Store observations, ignoring known ones. Returns how many were new."""

    now = timefmt.utc_now_db()

    before = conn.total_changes

    conn.executemany(
        "INSERT INTO observations "
        "(line_id, timestamp, platform, kind, raw, ingested_at) "
        "VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (line_id) DO NOTHING",
        (
            (
                compute_event_id(item.raw),
                timefmt.to_db(item.timestamp),
                item.platform,
                item.kind,
                item.raw,
                now,
            )
            for item in observations
        ),
    )

    return conn.total_changes - before


# =============================================
# READING
# =============================================


def _to_event(row: sqlite3.Row) -> Event:

    return Event(
        event_id=row["event_id"],
        timestamp=timefmt.from_db(row["timestamp"]),
        platform=row["platform"],
        event=EventInfo(
            category=row["category"],
            action=row["action"],
            outcome=row["outcome"],
        ),
        user=UserInfo(name=row["user_name"]),
        source=SourceInfo(ip=row["source_ip"]),
        host=row["host"],
        logon_type=row["logon_type"],
        status=row["status"],
        sub_status=row["sub_status"],
        raw=row["raw"],
    )


def query_events(
    conn: sqlite3.Connection,
    *,
    platform: Optional[str] = None,
    actions: Optional[Sequence[str]] = None,
    outcome: Optional[str] = None,
) -> List[Event]:
    """
    Stored events matching every given filter, oldest first.

    Ties on timestamp are broken by insertion order, which keeps the
    result, and so any correlation fingerprint built from it, stable
    between runs.
    """

    clauses: List[str] = []
    values: List[str] = []

    if platform is not None:
        clauses.append("platform = ?")
        values.append(platform)

    if actions is not None:
        marks = ", ".join("?" for _ in actions)
        clauses.append(f"action IN ({marks})")
        values.extend(actions)

    if outcome is not None:
        clauses.append("outcome = ?")
        values.append(outcome)

    where = f"WHERE {' AND '.join(clauses)} " if clauses else ""

    return [
        _to_event(row)
        for row in conn.execute(
            f"SELECT * FROM events {where}ORDER BY timestamp, id", values
        )
    ]


def count_observations(conn: sqlite3.Connection, kind: str) -> int:
    """Number of distinct stored observations of *kind*."""

    return conn.execute(
        "SELECT COUNT(*) FROM observations WHERE kind = ?", (kind,)
    ).fetchone()[0]


def count_files(conn: sqlite3.Connection, platform: str) -> int:
    """Number of collected files ingested for *platform*."""

    return conn.execute(
        "SELECT COUNT(*) FROM collected_files WHERE platform = ?",
        (platform,),
    ).fetchone()[0]
