"""
Storing alerts so that one finding stays one row.

As in :mod:`homesoc.db.events`, nothing here commits; the caller owns
the transaction.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Dict, List, NamedTuple, Optional, Tuple

from homesoc.db import timefmt

CREATED = "created"
UPDATED = "updated"
UNCHANGED = "unchanged"


class Alert(NamedTuple):
    """One finding, as produced by a detector."""

    rule_id: str
    entity_key: str
    window_start: datetime
    last_event_at: datetime
    severity: str
    platform: str
    event_count: int
    message: str
    user_name: Optional[str] = None
    source_ip: Optional[str] = None
    title: str = ""
    technique: str = ""
    host: Optional[str] = None
    likely_source: Optional[str] = None


def record(conn: sqlite3.Connection, alert: Alert) -> str:
    """
    Store *alert*, or fold it into the stored alert it continues.

    A stored alert is the same finding when rule and entity match and
    the two time spans overlap. Matching on overlap instead of an exact
    ``window_start`` covers events that arrive late and move the start
    of a burst earlier: that is still one burst.

    An update only ever widens. Once old events are pruned, the same
    burst is recomputed from fewer of them, and the stored alert must
    keep describing what was originally seen.
    """

    start = timefmt.to_db(alert.window_start)
    last = timefmt.to_db(alert.last_event_at)
    now = timefmt.utc_now_db()

    row = conn.execute(
        "SELECT id, window_start, last_event_at, event_count, host, "
        "likely_source FROM alerts "
        "WHERE rule_id = ? AND entity_key = ? "
        "AND window_start <= ? AND last_event_at >= ? "
        "ORDER BY window_start LIMIT 1",
        (alert.rule_id, alert.entity_key, last, start),
    ).fetchone()

    if row is None:

        conn.execute(
            "INSERT INTO alerts (rule_id, entity_key, window_start, "
            "last_event_at, severity, platform, user_name, source_ip, "
            "event_count, message, created_at, updated_at, title, technique, "
            "host, likely_source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                alert.rule_id,
                alert.entity_key,
                start,
                last,
                alert.severity,
                alert.platform,
                alert.user_name,
                alert.source_ip,
                alert.event_count,
                alert.message,
                now,
                now,
                alert.title,
                alert.technique,
                alert.host,
                alert.likely_source,
            ),
        )

        return CREATED

    # Alerts from before v1.6 have no host, and before v1.7 no source.

    conn.execute(
        "UPDATE alerts SET host = COALESCE(host, ?), "
        "likely_source = COALESCE(likely_source, ?) "
        "WHERE id = ? AND (host IS NULL OR likely_source IS NULL)",
        (alert.host, alert.likely_source, row["id"]),
    )

    grew = alert.event_count > row["event_count"]

    if not (grew or start < row["window_start"] or last > row["last_event_at"]):
        return UNCHANGED

    conn.execute(
        "UPDATE alerts SET window_start = min(window_start, ?), "
        "last_event_at = max(last_event_at, ?), "
        "event_count = max(event_count, ?), "
        "message = CASE WHEN ? THEN ? ELSE message END, "
        "host = CASE WHEN ? THEN ? ELSE host END, "
        "likely_source = CASE WHEN ? THEN ? ELSE likely_source END, "
        "updated_at = ? WHERE id = ?",
        (
            start,
            last,
            alert.event_count,
            int(grew),
            alert.message,
            int(grew),
            alert.host,
            int(grew),
            alert.likely_source,
            now,
            row["id"],
        ),
    )

    return UPDATED


def set_risk(
    conn: sqlite3.Connection, alert_id: int, history: str, risk: int, factors: str
) -> None:
    """Store an alert's risk score and the facts behind it."""

    conn.execute(
        "UPDATE alerts SET source_history = ?, risk = ?, risk_factors = ? "
        "WHERE id = ?",
        (history, risk, factors, alert_id),
    )


def all_alerts(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    """
    Every stored alert, oldest first.

    Includes the ``resolution`` of its incident, None while it has none.
    """

    return conn.execute(
        "SELECT a.*, i.resolution FROM alerts a "
        "LEFT JOIN incident_alerts ia ON ia.alert_id = a.id "
        "LEFT JOIN incidents i ON i.id = ia.incident_id ORDER BY a.id"
    ).fetchall()


def recent(
    conn: sqlite3.Connection, limit: int, by_risk: bool = False
) -> List[sqlite3.Row]:
    """
    The *limit* alerts with the latest activity, newest first.

    With *by_risk*, those with the highest risk instead.
    """

    order = "risk DESC, " if by_risk else ""

    return conn.execute(
        f"SELECT * FROM alerts ORDER BY {order}last_event_at DESC, id DESC "
        "LIMIT ?",
        (limit,),
    ).fetchall()


def count(conn: sqlite3.Connection) -> int:
    """Number of stored alerts."""

    return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


def activity_by_rule(
    conn: sqlite3.Connection,
) -> Dict[str, Tuple[int, str]]:
    """Per rule ID: how many alerts, and the time of the latest activity."""

    return {
        rule_id: (total, last)
        for rule_id, total, last in conn.execute(
            "SELECT rule_id, COUNT(*), MAX(last_event_at) FROM alerts "
            "GROUP BY rule_id"
        )
    }


def count_by_technique(conn: sqlite3.Connection) -> Dict[str, int]:
    """Number of alerts per ATT&CK technique."""

    return dict(
        tuple(row)
        for row in conn.execute(
            "SELECT technique, COUNT(*) FROM alerts GROUP BY technique"
        )
    )


def count_by_severity(conn: sqlite3.Connection) -> Dict[str, int]:
    """Number of alerts per severity name."""

    return dict(
        tuple(row)
        for row in conn.execute(
            "SELECT severity, COUNT(*) FROM alerts GROUP BY severity"
        )
    )


def top_sources(
    conn: sqlite3.Connection, limit: int
) -> List[Tuple[str, int]]:
    """Source addresses with the most alerts, most first."""

    return [
        tuple(row)
        for row in conn.execute(
            "SELECT source_ip, COUNT(*) AS n FROM alerts "
            "WHERE source_ip IS NOT NULL "
            "GROUP BY source_ip ORDER BY n DESC, source_ip LIMIT ?",
            (limit,),
        )
    ]
