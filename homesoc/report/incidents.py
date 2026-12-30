"""
Incidents: one for each attack, holding all the alerts it raised.

Alerts belong together when they come from the same source at about the
same time. Which alerts still need an incident is a question for the
database, so running this twice changes nothing the second time.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from typing import List, NamedTuple

from homesoc.common.log import get_logger
from homesoc.db import events as event_store
from homesoc.db import incidents as incident_store
from homesoc.db import open_database, timefmt, transaction
from homesoc.enrich.context import Context
from homesoc.enrich.scoring import explain, factors_of

logger = get_logger(__name__)


# Events printed by `homesoc incident show`.
SHOWN_EVENTS = 20


class IncidentResult(NamedTuple):
    """What one run produced."""

    created: List[str]
    extended: List[str]
    total: int


def generate(config) -> IncidentResult:
    """Group alerts that have no incident yet into incidents."""

    with closing(open_database(config)) as conn:

        with transaction(conn):
            grouped = incident_store.group_new_alerts(conn, config.incident_gap)

        rows = [incident_store.get(conn, number) for number in grouped.opened]

        total = sum(incident_store.count_by_status(conn).values())

    refs = [incident_store.incident_ref(row["id"]) for row in rows]

    extended = [
        incident_store.incident_ref(number) for number in sorted(grouped.extended)
    ]

    if rows:
        logger.info("New incidents created: %d", len(rows))

    for row, ref in zip(rows, refs):
        logger.info(
            "  [%s, risk %d] %s - %s (%d alert(s))",
            row["severity"],
            row["risk"],
            ref,
            row["title"],
            row["alert_count"],
        )

    if extended:
        logger.info("New alerts added to: %s", ", ".join(extended))

    if not rows and not extended:
        logger.info("No new alerts to convert into incidents")

    logger.info("Total incidents: %d", total)

    return IncidentResult(created=refs, extended=extended, total=total)


# =============================================
# DISPLAY
# =============================================


def _when(stamp: str) -> str:
    return stamp[:19].replace("T", " ")


def _status(row: sqlite3.Row) -> str:

    if row["resolution"]:
        return f"{row['status']}, {row['resolution'].replace('_', ' ')}"

    return row["status"]


def _source(row: sqlite3.Row, context: Context) -> str:

    asset = context.asset_for_address(row["source_ip"])

    return f"{row['source_ip']} ({asset.label})" if asset else row["source_ip"]


def describe_list(rows: List[sqlite3.Row], context: Context) -> str:
    """A short entry for each incident."""

    blocks = []

    for row in rows:

        about = [f"{row['alert_count']} alert(s)", _status(row)]

        if row["source_ip"]:
            about.insert(0, f"from {_source(row, context)}")

        blocks.append(
            f"  {incident_store.incident_ref(row['id'])}  "
            f"{row['severity']:<9}risk {row['risk']:<4}{row['title']}\n"
            f"             {_when(row['started_at'])}  ->  "
            f"{_when(row['last_activity'])}\n"
            f"             {', '.join(about)}\n"
        )

    return "\n".join(blocks)


def describe(conn: sqlite3.Connection, row: sqlite3.Row, context: Context) -> str:
    """Everything known about one incident."""

    lines = [
        f"{incident_store.incident_ref(row['id'])}  {row['title']}",
        "",
        f"  Status     {_status(row)}",
        f"  Risk       {row['risk']}  ({explain(factors_of(row))})",
        f"  Severity   {row['severity']}",
        f"  Source     {_source(row, context) if row['source_ip'] else 'unknown'}",
        f"  Target     {row['host'] or 'unknown'}",
        f"  Active     {_when(row['started_at'])}  ->  "
        f"{_when(row['last_activity'])} (UTC)",
        "",
        "Alerts",
    ]

    for alert in incident_store.alerts_of(conn, row["id"]):
        lines += [
            f"  {_when(alert['window_start'])}  {alert['severity']:<9}"
            f"risk {alert['risk']:<4}{alert['rule_id']}",
            f"      {alert['message']}",
        ]

    events, total = event_store.events_of(
        conn, row["group_key"], row["started_at"], row["last_activity"], SHOWN_EVENTS
    )

    lines += ["", "Events"]

    if not total:
        lines.append("  None stored any more; retention has deleted them.")

    for event in events:

        stamp = _when(timefmt.to_db(event.timestamp))

        lines.append(
            f"  {stamp}  {event.event.action:<14}{event.event.outcome:<9}"
            f"{event.user.name or 'unknown account'}"
        )

    if total > len(events):
        lines.append(f"  ... and {total - len(events)} more")

    actions = incident_store.actions_of(conn, row["id"])

    if actions:

        lines += ["", "Response"]

        for action in actions:
            lines.append(
                f"  {_when(action['created_at'])}  {action['action_type']} "
                f"{action['target']} ({action['status']})"
            )

    return "\n".join(lines)
