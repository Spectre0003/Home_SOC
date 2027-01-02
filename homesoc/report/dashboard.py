"""
Dashboard generation.

Writes a single self-contained ``dashboard.html`` from the database, with
no external CSS or JS, so it opens on a machine with no network. The
summary and incident stages use the same queries, so their totals agree.

This stage changes nothing in the database.
"""

from __future__ import annotations

import html
import sqlite3
from contextlib import closing
from typing import Dict, List, NamedTuple, Tuple

from homesoc.collect import runner
from homesoc.common.log import get_logger
from homesoc.db import alerts as alert_store
from homesoc.db import health, open_database, timefmt
from homesoc.db import incidents as incident_store
from homesoc.db import mutes as mute_store
from homesoc.enrich.attack import Coverage, coverage
from homesoc.enrich.context import Context
from homesoc.enrich.scoring import explain, factors_of
from homesoc.rules import loader

logger = get_logger(__name__)


SEVERITY_CLASSES = {
    "CRITICAL": "sev-critical",
    "HIGH": "sev-high",
    "MEDIUM": "sev-medium",
}


class DashboardResult(NamedTuple):
    """What one dashboard run summarised."""

    total_alerts: int
    total_incidents: int
    open_incidents: int
    total_actions: int
    output_file: str


def severity_class(severity: str) -> str:
    return SEVERITY_CLASSES.get(severity, "sev-unknown")


def cell(value) -> str:
    """Escape a value for table output, rendering None as a dash."""

    if value is None or value == "":
        return "-"

    return html.escape(str(value))


def when(stamp: str) -> str:
    """A database timestamp, shortened for display."""

    return stamp[:19].replace("T", " ")


def source_cell(address, context: Context) -> str:
    """An address, with the name of the machine if it is one of yours."""

    asset = context.asset_for_address(address)

    if asset is None:
        return cell(address)

    return f"{cell(address)}<div class='note'>{cell(asset.label)}</div>"


def build_ip_rows(sources: List[Tuple[str, int]], context: Context) -> str:

    rows = "".join(
        f"<tr><td>{source_cell(ip, context)}</td><td>{count}</td></tr>\n"
        for ip, count in sources
    )

    return rows or "<tr><td colspan='2'>No source IPs recorded.</td></tr>"


def build_incident_rows(
    incidents: List[sqlite3.Row], context: Context
) -> str:

    rows = "".join(
        "<tr>"
        f"<td>{incident_store.incident_ref(row['id'])}</td>"
        f"<td class='risk'>{row['risk']}</td>"
        f"<td>{when(row['last_activity'])}</td>"
        f"<td><span class='badge {severity_class(row['severity'])}'>"
        f"{cell(row['severity'])}</span></td>"
        f"<td>{cell(row['title'])}<div class='note'>"
        f"{cell(explain(factors_of(row)))}</div></td>"
        f"<td>{row['alert_count']}</td>"
        f"<td>{source_cell(row['source_ip'], context)}</td>"
        f"<td>{cell(row['user_name'])}</td>"
        f"<td>{cell(row['status'])}</td>"
        "</tr>\n"
        for row in incidents
    )

    return rows or "<tr><td colspan='9'>No open incidents.</td></tr>"


def build_action_rows(actions: List[sqlite3.Row]) -> str:

    rows = "".join(
        "<tr>"
        f"<td>{incident_store.action_ref(row['id'])}</td>"
        f"<td>{incident_store.incident_ref(row['incident_id'])}</td>"
        f"<td>{cell(row['action_type'])}</td>"
        f"<td>{cell(row['target'])}</td>"
        f"<td>{cell(row['status'])}</td>"
        f"<td>{when(row['created_at'])}</td>"
        "</tr>\n"
        for row in actions
    )

    return rows or "<tr><td colspan='6'>No response actions recorded.</td></tr>"


def build_failing(rows: List[sqlite3.Row]) -> str:
    """A warning for each source that is not being collected."""

    return "".join(
        "<p class='failing'>"
        + (
            "Detection is not working"
            if row["collector"] == health.DETECTION.collector
            else f"Not collecting from {cell(row['source'])}"
        )
        + f" since {when(row['failing_since'])}. Attacks are not being detected."
        f"<span class='note'><br>{cell(row['problem'])}</span></p>\n"
        for row in rows
    )


def build_coverage_rows(covered: List[Coverage], counts: Dict[str, int]) -> str:

    rows = "".join(
        "<tr>"
        f"<td>{cell(item.technique)}</td>"
        f"<td>{cell(item.name)}</td>"
        f"<td>{len(item.rules)}</td>"
        f"<td>{counts.get(item.technique, 0)}</td>"
        "</tr>\n"
        for item in covered
    )

    return rows or "<tr><td colspan='4'>No rules enabled.</td></tr>"


TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Home SOC Dashboard</title>
<style>
    body {{
        background-color: #0d1117;
        color: #c9d1d9;
        font-family: 'Consolas', 'Courier New', monospace;
        margin: 0;
        padding: 24px;
    }}
    h1 {{
        color: #58a6ff;
        border-bottom: 1px solid #30363d;
        padding-bottom: 12px;
    }}
    h2 {{
        color: #58a6ff;
        margin-top: 36px;
    }}
    .subtitle {{
        color: #8b949e;
        margin-top: -8px;
    }}
    .cards {{
        display: flex;
        flex-wrap: wrap;
        gap: 16px;
        margin-top: 16px;
    }}
    .card {{
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 16px 24px;
        min-width: 160px;
    }}
    .card .value {{
        font-size: 28px;
        font-weight: bold;
    }}
    .card .label {{
        color: #8b949e;
        font-size: 13px;
        text-transform: uppercase;
    }}
    table {{
        border-collapse: collapse;
        width: 100%;
        margin-top: 12px;
        background-color: #161b22;
    }}
    th, td {{
        border: 1px solid #30363d;
        padding: 8px 12px;
        text-align: left;
        font-size: 13px;
    }}
    th {{
        background-color: #21262d;
        color: #8b949e;
        text-transform: uppercase;
    }}
    .badge {{
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: bold;
        font-size: 12px;
    }}
    .sev-critical {{ background-color: #f8514933; color: #f85149; }}
    .sev-high     {{ background-color: #db6d2833; color: #db6d28; }}
    .sev-medium   {{ background-color: #58a6ff33; color: #58a6ff; }}
    .sev-unknown  {{ background-color: #8b949e33; color: #8b949e; }}
    .risk {{ font-size: 18px; font-weight: bold; text-align: right; }}
    .note {{ color: #8b949e; font-size: 12px; margin-top: 4px; }}
    .failing {{ border-left: 4px solid #f85149; padding: 8px 12px; background-color: #f8514922; }}
    footer {{
        color: #8b949e;
        margin-top: 40px;
        font-size: 12px;
    }}
</style>
</head>
<body>

<h1>Home SOC Dashboard</h1>
<p class="subtitle">Generated {generated_at}. All times are UTC.{muted}</p>
{failing}

<div class="cards">
    <div class="card"><div class="value">{total_alerts}</div><div class="label">Total Alerts</div></div>
    <div class="card"><div class="value">{critical}</div><div class="label">Critical Alerts</div></div>
    <div class="card"><div class="value">{high}</div><div class="label">High Alerts</div></div>
    <div class="card"><div class="value">{medium}</div><div class="label">Medium Alerts</div></div>
    <div class="card"><div class="value">{total_incidents}</div><div class="label">Total Incidents</div></div>
    <div class="card"><div class="value">{open_incidents}</div><div class="label">Open Incidents</div></div>
    <div class="card"><div class="value">{total_actions}</div><div class="label">Response Actions</div></div>
</div>

<h2>Top Source IPs</h2>
<table>
    <tr><th>Source IP</th><th>Alert Count</th></tr>
    {ip_rows}
</table>

<h2>Open Incidents, Highest Risk First</h2>
<table>
    <tr><th>Incident ID</th><th>Risk</th><th>Last Activity</th><th>Severity</th><th>Finding</th><th>Alerts</th><th>Source IP</th><th>Account</th><th>Status</th></tr>
    {incident_rows}
</table>

<h2>ATT&amp;CK Coverage</h2>
<table>
    <tr><th>Technique</th><th>Name</th><th>Rules</th><th>Alerts</th></tr>
    {coverage_rows}
</table>

<h2>Recent Response Actions</h2>
<table>
    <tr><th>Action ID</th><th>Incident ID</th><th>Action</th><th>Target</th><th>Status</th><th>Timestamp</th></tr>
    {action_rows}
</table>

<footer>Home SOC — log-only lab environment. All response actions are simulated.</footer>

</body>
</html>
"""


def generate(config) -> DashboardResult:
    """Build the dashboard from the database."""

    limit = config.get("reporting.recent_limit")

    covered = coverage(loader.load(config))

    with closing(open_database(config)) as conn:

        muted = mute_store.active(conn)
        failing = health.failing(conn, runner.watched(config))
        techniques = alert_store.count_by_technique(conn)
        severities = alert_store.count_by_severity(conn)
        sources = alert_store.top_sources(conn, 10)
        statuses = incident_store.count_by_status(conn)
        incidents = incident_store.listed(conn, limit)
        actions = incident_store.recent_actions(conn, limit)
        total_actions = incident_store.count_actions(conn)

    total_alerts = sum(severities.values())
    total_incidents = sum(statuses.values())
    open_incidents = total_incidents - statuses.get("closed", 0)

    output = TEMPLATE.format(
        generated_at=when(timefmt.utc_now_db()),
        muted=cell(
            " Muted now: "
            + "; ".join(
                f"{mute_store.describe(mute)} until {when(mute['ends_at'])}"
                for mute in muted
            )
        )
        if muted
        else "",
        failing=build_failing(failing),
        total_alerts=total_alerts,
        critical=severities.get("CRITICAL", 0),
        high=severities.get("HIGH", 0),
        medium=severities.get("MEDIUM", 0),
        total_incidents=total_incidents,
        open_incidents=open_incidents,
        total_actions=total_actions,
        ip_rows=build_ip_rows(sources, config.context),
        incident_rows=build_incident_rows(incidents, config.context),
        action_rows=build_action_rows(actions),
        coverage_rows=build_coverage_rows(covered, techniques),
    )

    destination = config.dashboard_file

    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        destination.write_text(output, encoding="utf-8")

    except PermissionError:
        logger.error("Permission denied writing %s", destination)
        raise

    logger.info("Total alerts:     %d", total_alerts)
    logger.info(
        "Total incidents:  %d (%d open)", total_incidents, open_incidents
    )
    logger.info("Response actions: %d", total_actions)
    logger.info("Dashboard written to %s", destination)

    return DashboardResult(
        total_alerts=total_alerts,
        total_incidents=total_incidents,
        open_incidents=open_incidents,
        total_actions=total_actions,
        output_file=str(destination),
    )
