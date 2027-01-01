"""
Which incidents someone should be told about, and which they were.

As in :mod:`homesoc.db.events`, nothing here commits; the caller owns
the transaction.
"""

from __future__ import annotations

import sqlite3
from typing import List, NamedTuple, Optional

from homesoc.common.severity import Severity
from homesoc.db import incidents as incident_store
from homesoc.db import timefmt

NEW = "new"
REOPENED = "reopened"
WORSE = "worse"


class Pending(NamedTuple):
    """An incident to tell someone about."""

    incident: sqlite3.Row
    reason: str
    history_id: int


def _reason(conn: sqlite3.Connection, row: sqlite3.Row) -> Optional[str]:

    last = conn.execute(
        "SELECT severity, history_id FROM notifications "
        "WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
        (row["id"],),
    ).fetchone()

    if last is None:
        return NEW

    # Not if a person reopened it: they know.

    reopened = conn.execute(
        "SELECT 1 FROM incident_history WHERE incident_id = ? AND id > ? "
        "AND action = 'reopened' AND actor = ?",
        (row["id"], last["history_id"], incident_store.AUTOMATIC),
    ).fetchone()

    if reopened:
        return REOPENED

    if Severity[row["severity"]] > Severity[last["severity"]]:
        return WORSE

    return None


def pending(conn: sqlite3.Connection, min_risk: int) -> List[Pending]:
    """
    What to send now, highest risk first.

    An incident is worth a message when it is new, when it reopened
    because the attack went on, and when it became more severe. More
    attempts in the same attack are not.
    """

    found = []

    for row in incident_store.active(conn):

        if row["risk"] < min_risk:
            continue

        reason = _reason(conn, row)

        if reason is None:
            continue

        latest = conn.execute(
            "SELECT MAX(id) FROM incident_history WHERE incident_id = ?",
            (row["id"],),
        ).fetchone()[0]

        found.append(Pending(row, reason, latest))

    return sorted(found, key=lambda item: (-item.incident["risk"], item.incident["id"]))


def record(conn: sqlite3.Connection, sent: List[Pending]) -> None:
    """Remember that these were delivered."""

    now = timefmt.utc_now_db()

    conn.executemany(
        "INSERT INTO notifications "
        "(incident_id, sent_at, reason, severity, history_id) "
        "VALUES (?, ?, ?, ?, ?)",
        [
            (
                item.incident["id"], now, item.reason,
                item.incident["severity"], item.history_id,
            )
            for item in sent
        ],
    )
