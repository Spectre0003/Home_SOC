"""
Storing and querying incidents and response actions.

As in :mod:`homesoc.db.events`, nothing here commits; the caller owns
the transaction.
"""

from __future__ import annotations

import sqlite3
from typing import List

from homesoc.db import timefmt

_INCIDENTS = (
    "SELECT i.id, i.status, i.created_at, a.title, a.severity, a.platform, "
    "a.user_name, a.source_ip, a.event_count, a.message, a.window_start, "
    "a.last_event_at, a.host, a.risk, a.risk_factors FROM incidents i JOIN alerts a ON a.id = i.alert_id "
)


def incident_ref(incident_id: int) -> str:
    """The identifier people see, such as ``INC-00012``."""

    return f"INC-{incident_id:05d}"


def action_ref(action_id: int) -> str:
    """The identifier people see, such as ``ACT-00003``."""

    return f"ACT-{action_id:05d}"


def open_for_new_alerts(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    """Open an incident for every alert without one. Returns those opened."""

    newest = conn.execute(
        "SELECT COALESCE(MAX(id), 0) FROM incidents"
    ).fetchone()[0]

    conn.execute(
        "INSERT INTO incidents (alert_id, created_at) "
        "SELECT a.id, ? FROM alerts a "
        "WHERE NOT EXISTS (SELECT 1 FROM incidents i WHERE i.alert_id = a.id) "
        "ORDER BY a.window_start, a.id",
        (timefmt.utc_now_db(),),
    )

    return conn.execute(
        _INCIDENTS + "WHERE i.id > ? ORDER BY i.id", (newest,)
    ).fetchall()


def awaiting_action(
    conn: sqlite3.Connection, action_type: str
) -> List[sqlite3.Row]:
    """Open incidents for which *action_type* has not been recorded."""

    return conn.execute(
        _INCIDENTS + "WHERE i.status = 'open' AND NOT EXISTS ("
        "SELECT 1 FROM response_actions r "
        "WHERE r.incident_id = i.id AND r.action_type = ?) ORDER BY i.id",
        (action_type,),
    ).fetchall()


def add_action(
    conn: sqlite3.Connection, incident_id: int, action_type: str, target: str
) -> int:
    """Record one simulated action. Returns its id."""

    return conn.execute(
        "INSERT INTO response_actions "
        "(incident_id, action_type, target, created_at) VALUES (?, ?, ?, ?)",
        (incident_id, action_type, target, timefmt.utc_now_db()),
    ).lastrowid


def riskiest(conn: sqlite3.Connection, limit: int) -> List[sqlite3.Row]:
    """The *limit* open incidents with the highest risk, then the newest."""

    return conn.execute(
        _INCIDENTS + "WHERE i.status = 'open' "
        "ORDER BY a.risk DESC, a.last_event_at DESC, i.id DESC LIMIT ?",
        (limit,),
    ).fetchall()


def recent_actions(conn: sqlite3.Connection, limit: int) -> List[sqlite3.Row]:
    """The *limit* newest response actions."""

    return conn.execute(
        "SELECT * FROM response_actions ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


def count_by_status(conn: sqlite3.Connection) -> dict:
    """Number of incidents per status."""

    return dict(
        tuple(row)
        for row in conn.execute(
            "SELECT status, COUNT(*) FROM incidents GROUP BY status"
        )
    )


def count_actions(conn: sqlite3.Connection) -> int:
    """Number of recorded response actions."""

    return conn.execute("SELECT COUNT(*) FROM response_actions").fetchone()[0]
