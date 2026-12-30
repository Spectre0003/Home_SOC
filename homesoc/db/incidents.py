"""
Storing and querying incidents and response actions.

An incident holds its status and which alerts belong to it. What
happened is read from those alerts, so it is never out of date. Where one
alert has to stand for the incident, it is the one with the highest risk.
Between equals, it is the one with the more specific ATT&CK technique:
password spraying (T1110.003) says more than guessing (T1110.001), and
both say more than brute force in general (T1110).

As in :mod:`homesoc.db.events`, nothing here commits; the caller owns
the transaction.
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from typing import List, Mapping, NamedTuple, Optional, Sequence, Set

from homesoc.db import timefmt

SEVERITY_ORDER = (
    "CASE {0}.severity WHEN 'CRITICAL' THEN 5 WHEN 'HIGH' THEN 4 "
    "WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 2 ELSE 1 END"
)

# One row per incident: its own columns, those of its leading alert, and
# totals over all of its alerts.

_INCIDENTS = f"""
WITH ranked AS (
    SELECT ia.incident_id, a.*,
        ROW_NUMBER() OVER (
            PARTITION BY ia.incident_id
            ORDER BY a.risk DESC, {SEVERITY_ORDER.format("a")} DESC,
                length(a.technique) DESC, a.technique DESC, a.id
        ) AS place,
        COUNT(*) OVER (PARTITION BY ia.incident_id) AS alert_count,
        MIN(a.window_start) OVER (PARTITION BY ia.incident_id) AS started_at,
        MAX(a.last_event_at) OVER (PARTITION BY ia.incident_id) AS last_activity
    FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id
)
SELECT i.id, i.group_key, i.status, i.resolution, i.seen_until, i.created_at, i.updated_at,
    r.title, r.severity, r.platform, r.user_name, r.host, r.message,
    r.event_count, r.risk, r.risk_factors, r.alert_count, r.started_at,
    r.last_activity, COALESCE(r.source_ip, r.likely_source) AS source_ip
FROM incidents i JOIN ranked r ON r.incident_id = i.id AND r.place = 1
"""


# The actor in the history when it was not a person.
AUTOMATIC = "homesoc"


class Grouped(NamedTuple):
    """What grouping new alerts did, as incident ids."""

    opened: List[int]
    extended: Set[int]


# =============================================
# REFERENCES
# =============================================


def incident_ref(incident_id: int) -> str:
    """The identifier people see, such as ``INC-00012``."""

    return f"INC-{incident_id:05d}"


def action_ref(action_id: int) -> str:
    """The identifier people see, such as ``ACT-00003``."""

    return f"ACT-{action_id:05d}"


def parse_ref(text: str) -> Optional[int]:
    """The id in ``INC-00012``, ``inc-12`` or ``12``, or None."""

    digits = text.strip().upper()

    if digits.startswith("INC-"):
        digits = digits[4:]

    # isdecimal alone accepts digits of other scripts.

    return int(digits) if digits.isascii() and digits.isdecimal() else None


# =============================================
# GROUPING
# =============================================


def group_key(alert: Mapping) -> str:
    """What an alert has in common with others from the same attack."""

    source = alert["source_ip"] or alert["likely_source"]

    return f"source:{source}" if source else f"host:{alert['host'] or 'unknown'}"


def group_new_alerts(conn: sqlite3.Connection, gap: timedelta) -> Grouped:
    """
    Put every alert that has no incident into one.

    It joins the latest incident with the same source that is no further
    than *gap* away in time. Otherwise it opens a new one. A closed
    incident can be joined too: :func:`reopen_continued` then decides
    whether the alert is news.

    Existing incidents are never merged, so a number someone has noted
    down keeps meaning the same thing.
    """

    now = timefmt.utc_now_db()

    opened: List[int] = []
    extended: Set[int] = set()

    alerts = conn.execute(
        "SELECT * FROM alerts a WHERE NOT EXISTS "
        "(SELECT 1 FROM incident_alerts ia WHERE ia.alert_id = a.id) "
        "ORDER BY window_start, id"
    ).fetchall()

    for alert in alerts:

        key = group_key(alert)

        # Compared as stored text, which sorts by time.

        earliest = timefmt.to_db(timefmt.from_db(alert["window_start"]) - gap)
        latest = timefmt.to_db(timefmt.from_db(alert["last_event_at"]) + gap)

        row = conn.execute(
            "SELECT i.id FROM incidents i "
            "JOIN incident_alerts ia ON ia.incident_id = i.id "
            "JOIN alerts a ON a.id = ia.alert_id "
            "WHERE i.group_key = ? GROUP BY i.id "
            "HAVING MIN(a.window_start) <= ? AND MAX(a.last_event_at) >= ? "
            "ORDER BY MAX(a.last_event_at) DESC, i.id DESC LIMIT 1",
            (key, latest, earliest),
        ).fetchone()

        if row is None:

            incident_id = conn.execute(
                "INSERT INTO incidents (group_key, created_at, updated_at) "
                "VALUES (?, ?, ?)",
                (key, now, now),
            ).lastrowid

            opened.append(incident_id)

            add_history(conn, incident_id, AUTOMATIC, "opened", alert["title"])

        else:

            incident_id = row["id"]

            if incident_id not in opened:

                extended.add(incident_id)

                conn.execute(
                    "UPDATE incidents SET updated_at = ? WHERE id = ?",
                    (now, incident_id),
                )

                add_history(
                    conn, incident_id, AUTOMATIC, "alert added", alert["title"]
                )

        conn.execute(
            "INSERT INTO incident_alerts (alert_id, incident_id) VALUES (?, ?)",
            (alert["id"], incident_id),
        )

    return Grouped(opened, extended)


def reopen_continued(conn: sqlite3.Connection) -> List[int]:
    """
    Reopen closed incidents that have activity from after they were closed
    over. Returns their ids.

    Whoever closed one judged what there was to see. More of the same
    attack has not been judged by anyone.
    """

    rows = conn.execute(
        _INCIDENTS + "WHERE i.status = 'closed' "
        "AND r.last_activity > i.seen_until ORDER BY i.id"
    ).fetchall()

    for row in rows:

        set_status(conn, row["id"], "open")

        add_history(
            conn, row["id"], AUTOMATIC, "reopened", "activity continued"
        )

    return [row["id"] for row in rows]


# =============================================
# STATUS AND HISTORY
# =============================================


def set_status(
    conn: sqlite3.Connection,
    incident_id: int,
    status: str,
    resolution: Optional[str] = None,
    seen_until: Optional[str] = None,
) -> None:
    """Change an incident's status. The last two are for closing it."""

    conn.execute(
        "UPDATE incidents SET status = ?, resolution = ?, seen_until = ?, "
        "updated_at = ? WHERE id = ?",
        (status, resolution, seen_until, timefmt.utc_now_db(), incident_id),
    )


def add_history(
    conn: sqlite3.Connection, incident_id: int, actor: str, action: str, detail: str
) -> None:
    """Record one thing that happened to an incident."""

    conn.execute(
        "INSERT INTO incident_history (incident_id, at, actor, action, detail) "
        "VALUES (?, ?, ?, ?, ?)",
        (incident_id, timefmt.utc_now_db(), actor, action, detail),
    )


def history_of(conn: sqlite3.Connection, incident_id: int) -> List[sqlite3.Row]:
    """An incident's history, oldest first."""

    return conn.execute(
        "SELECT * FROM incident_history WHERE incident_id = ? ORDER BY id",
        (incident_id,),
    ).fetchall()


# =============================================
# QUERIES
# =============================================


def get(conn: sqlite3.Connection, incident_id: int) -> Optional[sqlite3.Row]:
    """One incident, or None."""

    return conn.execute(
        _INCIDENTS + "WHERE i.id = ?", (incident_id,)
    ).fetchone()


def listed(
    conn: sqlite3.Connection,
    limit: int,
    statuses: Sequence[str] = ("open", "investigating"),
    min_risk: int = 0,
) -> List[sqlite3.Row]:
    """Incidents with one of *statuses*, highest risk first, then newest."""

    marks = ", ".join("?" for _ in statuses)

    return conn.execute(
        _INCIDENTS + f"WHERE i.status IN ({marks}) AND r.risk >= ? "
        "ORDER BY r.risk DESC, r.last_activity DESC, i.id DESC LIMIT ?",
        (*statuses, min_risk, limit),
    ).fetchall()


def alerts_of(conn: sqlite3.Connection, incident_id: int) -> List[sqlite3.Row]:
    """The alerts of one incident, in the order they began."""

    return conn.execute(
        "SELECT a.* FROM alerts a "
        "JOIN incident_alerts ia ON ia.alert_id = a.id "
        "WHERE ia.incident_id = ? ORDER BY a.window_start, a.id",
        (incident_id,),
    ).fetchall()


def count_by_status(conn: sqlite3.Connection) -> dict:
    """Number of incidents per status."""

    return dict(
        tuple(row)
        for row in conn.execute(
            "SELECT status, COUNT(*) FROM incidents GROUP BY status"
        )
    )


# =============================================
# RESPONSE ACTIONS
# =============================================


def awaiting_action(
    conn: sqlite3.Connection, action_type: str
) -> List[sqlite3.Row]:
    """Incidents not closed, without a recorded *action_type*."""

    return conn.execute(
        _INCIDENTS + "WHERE i.status != 'closed' AND NOT EXISTS ("
        "SELECT 1 FROM response_actions x "
        "WHERE x.incident_id = i.id AND x.action_type = ?) ORDER BY i.id",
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


def actions_of(conn: sqlite3.Connection, incident_id: int) -> List[sqlite3.Row]:
    """The response actions of one incident."""

    return conn.execute(
        "SELECT * FROM response_actions WHERE incident_id = ? ORDER BY id",
        (incident_id,),
    ).fetchall()


def recent_actions(conn: sqlite3.Connection, limit: int) -> List[sqlite3.Row]:
    """The *limit* newest response actions."""

    return conn.execute(
        "SELECT * FROM response_actions ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()


def count_actions(conn: sqlite3.Connection) -> int:
    """Number of recorded response actions."""

    return conn.execute("SELECT COUNT(*) FROM response_actions").fetchone()[0]
