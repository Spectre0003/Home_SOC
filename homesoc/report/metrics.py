"""
Operational metrics, computed over the stored data (Stage 9).

Pure read-only queries returning plain data, so the web layer and any
later report share one source of truth. Timestamps are parsed in Python
rather than with SQLite's date functions, whose handling of the trailing
``Z`` and microseconds varies between versions.
"""

from __future__ import annotations

import sqlite3
from statistics import mean, median
from typing import Dict, List, NamedTuple, Optional

from homesoc.db import incidents as incident_store
from homesoc.db import timefmt

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
ALL_STATUSES = ("open", "investigating", "closed")


# =============================================
# DURATIONS
# =============================================


class Duration(NamedTuple):
    """An average and a typical (median) span, with how many it is over."""

    count: int
    average_seconds: float
    median_seconds: float


def format_duration(seconds: Optional[float]) -> str:
    """A span of seconds as a short human string."""

    if seconds is None:
        return "\u2014"

    seconds = int(round(seconds))

    if seconds < 60:
        return f"{seconds}s"

    parts = []

    for label, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if seconds >= size:
            parts.append(f"{seconds // size}{label}")
            seconds %= size

    # The two largest units are enough to read at a glance.
    return " ".join(parts[:2])


def _spans(pairs) -> Optional[Duration]:
    """A :class:`Duration` over (start, end) timestamp-string pairs."""

    seconds = [
        (timefmt.from_db(end) - timefmt.from_db(start)).total_seconds()
        for start, end in pairs
        if start and end
    ]

    seconds = [value for value in seconds if value >= 0]

    if not seconds:
        return None

    return Duration(len(seconds), mean(seconds), median(seconds))


def detection_latency(conn: sqlite3.Connection) -> Optional[Duration]:
    """
    How long from an attack's first event to the alert being recorded.

    In a timer-driven pipeline this is dominated by the polling interval
    and by how long it takes enough events to cross a threshold; it is a
    latency, not an instant detection time.
    """

    return _spans(
        conn.execute("SELECT window_start, created_at FROM alerts").fetchall()
    )


def resolution_time(conn: sqlite3.Connection) -> Optional[Duration]:
    """How long from an incident opening to its latest close."""

    return _spans(
        conn.execute(
            "SELECT i.created_at, ("
            "  SELECT h.at FROM incident_history h "
            "  WHERE h.incident_id = i.id AND h.action = 'closed' "
            "  ORDER BY h.id DESC LIMIT 1"
            ") FROM incidents i WHERE i.status = 'closed'"
        ).fetchall()
    )


# =============================================
# OVER TIME
# =============================================


def alerts_per_day(conn: sqlite3.Connection, limit: int = 60) -> List[tuple]:
    """(day, count) for each day that has alerts, the last *limit* of them."""

    rows = conn.execute(
        "SELECT substr(window_start, 1, 10) AS day, COUNT(*) "
        "FROM alerts GROUP BY day ORDER BY day"
    ).fetchall()

    return [tuple(row) for row in rows[-limit:]]


def incidents_per_day_by_severity(
    conn: sqlite3.Connection, limit: int = 60
) -> tuple:
    """
    Days, and per-severity counts of incidents that began on each.

    Returns ``(days, {severity: [counts aligned with days]})``. Reuses the
    incident query so the numbers match the queue exactly.
    """

    rows = incident_store.search(
        conn, statuses=ALL_STATUSES, sort="started", descending=False, limit=100000
    )

    per_day: Dict[str, Dict[str, int]] = {}

    for row in rows:
        day = row["started_at"][:10]
        per_day.setdefault(day, {})
        per_day[day][row["severity"]] = per_day[day].get(row["severity"], 0) + 1

    days = sorted(per_day)[-limit:]

    present = [sev for sev in SEVERITIES if any(per_day[d].get(sev) for d in days)]

    series = {
        sev: [per_day[day].get(sev, 0) for day in days] for sev in present
    }

    return days, series


# =============================================
# TOP LISTS AND RULE EFFICACY
# =============================================


def top_accounts(conn: sqlite3.Connection, limit: int = 10) -> List[tuple]:
    """Accounts named in the most alerts."""

    return [
        tuple(row)
        for row in conn.execute(
            "SELECT user_name, COUNT(*) AS n FROM alerts "
            "WHERE user_name IS NOT NULL "
            "GROUP BY user_name ORDER BY n DESC, user_name LIMIT ?",
            (limit,),
        )
    ]


class RuleEfficacy(NamedTuple):
    """How one rule's alerts turned out, once their incidents were judged."""

    rule_id: str
    total: int
    confirmed: int
    test: int
    false_positive: int

    @property
    def resolved(self) -> int:
        return self.confirmed + self.test + self.false_positive

    @property
    def false_positive_rate(self) -> Optional[float]:
        """Share of judged alerts that were false, or None if none judged."""

        return self.false_positive / self.resolved if self.resolved else None


def rule_efficacy(conn: sqlite3.Connection) -> List[RuleEfficacy]:
    """
    Per rule: how many alerts fired, and how their incidents were resolved.

    A confirmed or test incident is a real attack (a test is one of your
    own); a false positive is not. An alert belongs to one incident, so
    nothing is double-counted.
    """

    rows = conn.execute(
        "SELECT a.rule_id, COUNT(*) AS total, "
        "SUM(i.resolution = 'confirmed') AS confirmed, "
        "SUM(i.resolution = 'test') AS test, "
        "SUM(i.resolution = 'false_positive') AS false_positive "
        "FROM alerts a "
        "LEFT JOIN incident_alerts ia ON ia.alert_id = a.id "
        "LEFT JOIN incidents i ON i.id = ia.incident_id "
        "AND i.status = 'closed' "
        "GROUP BY a.rule_id ORDER BY total DESC, a.rule_id"
    ).fetchall()

    return [
        RuleEfficacy(
            row["rule_id"],
            row["total"],
            row["confirmed"] or 0,
            row["test"] or 0,
            row["false_positive"] or 0,
        )
        for row in rows
    ]


class SourceRow(NamedTuple):
    """One source address, summarised across its alerts."""

    ip: str
    alerts: int
    incidents: int
    max_risk: int
    first: str
    last: str


def source_summary(conn: sqlite3.Connection) -> List[SourceRow]:
    """Every source address, riskiest first."""

    rows = conn.execute(
        "SELECT a.source_ip AS ip, COUNT(*) AS alerts, "
        "COUNT(DISTINCT ia.incident_id) AS incidents, MAX(a.risk) AS max_risk, "
        "MIN(a.window_start) AS first, MAX(a.last_event_at) AS last "
        "FROM alerts a "
        "LEFT JOIN incident_alerts ia ON ia.alert_id = a.id "
        "WHERE a.source_ip IS NOT NULL "
        "GROUP BY a.source_ip ORDER BY max_risk DESC, alerts DESC, a.source_ip"
    ).fetchall()

    return [SourceRow(*row) for row in rows]
