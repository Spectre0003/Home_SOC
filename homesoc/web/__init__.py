"""
A small, read-only web view of the data (Stage 9, ADR 0011).

The connection is opened with ``PRAGMA query_only``, and nothing here
imports a code path that writes, so a request cannot change anything
however it is shaped. It is meant to be reached over localhost only; see
the README before exposing it. Changing an incident still goes through
``homesoc incident`` -- the CLI is the one place the state machine lives,
and the web layer is a reader of the same data, not a second copy of the
rules.

Log content is untrusted (an account name is whatever someone typed at a
login prompt). Templates escape every value by default, so a name like
``<script>`` is shown, not run -- the same care the Discord messages take
by wrapping such text as code.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Optional, Tuple

from flask import Flask, abort, g, render_template, request
from werkzeug.exceptions import HTTPException

from homesoc.db import DatabaseError, DatabaseNotFound, connect, health, timefmt
from homesoc.db import alerts as alert_store
from homesoc.db import events as event_store
from homesoc.db import incidents as incident_store
from homesoc.enrich.scoring import explain, factors_of
from homesoc.report import metrics

# Events shown on one incident page; older ones are summarised as a count.
TIMELINE = 200

SORTS = ("risk", "recent", "started", "severity", "alerts")
STATUSES = ("open", "investigating", "closed")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
DEFAULT_STATUSES = ("open", "investigating")

SEVERITY_CLASS = {
    "CRITICAL": "sev-critical",
    "HIGH": "sev-high",
    "MEDIUM": "sev-medium",
}

SEVERITY_COLOR = {
    "CRITICAL": "#f85149",
    "HIGH": "#db6d28",
    "MEDIUM": "#58a6ff",
    "LOW": "#3fb950",
    "INFO": "#8b949e",
}


# =============================================
# FILTERS FROM THE QUERY STRING
# =============================================


def _time(value: str, *, end: bool) -> Optional[str]:
    """
    A ``datetime-local`` value as a database timestamp, or None.

    The minute is kept; seconds fill the whole minute, so ``until`` covers
    it and ``since`` starts at it.
    """

    text = (value or "").strip().replace(" ", "T")

    if not text:
        return None

    if "T" not in text:
        text += "T23:59" if end else "T00:00"

    try:
        datetime.fromisoformat(text)

    except ValueError:
        return None

    return text[:16] + (":59.999999Z" if end else ":00.000000Z")


def _parse(args) -> Tuple[dict, dict]:
    """Turn the query string into search arguments and form state."""

    statuses = [value for value in args.getlist("status") if value in STATUSES]
    severities = [value for value in args.getlist("severity") if value in SEVERITIES]

    platform = args.get("platform", "")
    account = (args.get("account") or "").strip()
    source = (args.get("source") or "").strip()
    since = (args.get("since") or "").strip()
    until = (args.get("until") or "").strip()
    sort = args.get("sort") if args.get("sort") in SORTS else "risk"
    descending = args.get("dir", "desc") != "asc"

    try:
        min_risk = min(100, max(0, int(args.get("min_risk") or 0)))

    except ValueError:
        min_risk = 0

    query = dict(
        statuses=tuple(statuses) or DEFAULT_STATUSES,
        severities=tuple(severities),
        min_risk=min_risk,
        platform=platform if platform in ("linux", "windows") else None,
        account=account or None,
        source=source or None,
        since=_time(since, end=False),
        until=_time(until, end=True),
        sort=sort,
        descending=descending,
    )

    shown = dict(
        status=statuses,
        severity=severities,
        platform=platform,
        account=account,
        source=source,
        since=since,
        until=until,
        sort=sort,
        dir="desc" if descending else "asc",
        min_risk=args.get("min_risk") or "",
        filtered=bool(args),
    )

    return query, shown


# =============================================
# THE APP
# =============================================


def create_app(config) -> Flask:
    """Build the read-only web application for *config*."""

    app = Flask(__name__)

    def get_db():
        conn = getattr(g, "homesoc_db", None)

        if conn is None:
            conn = g.homesoc_db = connect(
                config.database_path,
                busy_timeout_ms=config.get("database.busy_timeout_ms"),
                create=False,
                read_only=True,
            )

        return conn

    @app.teardown_appcontext
    def _close_db(_exception):
        conn = getattr(g, "homesoc_db", None)

        if conn is not None:
            conn.close()

    def shell(conn) -> dict:
        """What every page shows: the status counts and any health warning."""

        from homesoc.collect import runner

        warnings = []

        for row in health.failing(conn, runner.watched(config)):

            since = _display(row["failing_since"])

            if row["collector"] == health.DETECTION.collector:
                warnings.append(f"Detection is not working (since {since}).")

            else:
                warnings.append(
                    f"Not collecting from {row['source']} since {since}. "
                    "Attacks there are not being detected."
                )

        return {
            "counts": incident_store.count_by_status(conn),
            "warnings": warnings,
        }

    # -----------------------------------------
    # Display helpers, as template filters
    # -----------------------------------------

    app.add_template_filter(_display, "when")
    app.add_template_filter(incident_store.incident_ref, "ref")
    app.add_template_filter(incident_store.action_ref, "aref")

    @app.template_filter("sev")
    def _sev(severity):
        return SEVERITY_CLASS.get(severity, "sev-unknown")

    @app.template_filter("asset")
    def _asset(address):
        found = config.context.asset_for_address(address)
        return found.label if found else ""

    @app.template_filter("dur")
    def _dur(seconds):
        return metrics.format_duration(seconds)

    @app.template_filter("blocked")
    def _blocked(address):
        return config.context.blocked_reason(address) or ""

    # -----------------------------------------
    # Pages
    # -----------------------------------------

    @app.route("/")
    def queue():

        conn = get_db()

        query, shown = _parse(request.args)

        incidents = incident_store.search(conn, **query)

        return render_template(
            "queue.html",
            incidents=incidents,
            shown=shown,
            statuses=STATUSES,
            severities=SEVERITIES,
            sorts=SORTS,
            risk=lambda row: explain(factors_of(row)),
            **shell(conn),
        )

    @app.route("/incident/<int:number>")
    def incident(number):

        conn = get_db()

        row = incident_store.get(conn, number)

        if row is None:
            abort(404)

        events, total = event_store.events_of(
            conn, row["group_key"], row["started_at"], row["last_activity"], TIMELINE
        )

        return render_template(
            "incident.html",
            inc=row,
            risk=explain(factors_of(row)),
            alerts=incident_store.alerts_of(conn, number),
            events=events,
            total=total,
            shown_events=len(events),
            actions=incident_store.actions_of(conn, number),
            history=incident_store.history_of(conn, number),
            **shell(conn),
        )

    @app.route("/metrics")
    def metrics_page():

        conn = get_db()

        per_day = metrics.alerts_per_day(conn)
        days, series = metrics.incidents_per_day_by_severity(conn)

        chart_data = {
            "alerts": {
                "labels": [day for day, _ in per_day],
                "values": [count for _, count in per_day],
            },
            "incidents": {
                "labels": days,
                "datasets": [
                    {"label": sev, "data": series[sev], "color": SEVERITY_COLOR[sev]}
                    for sev in series
                ],
            },
        }

        return render_template(
            "metrics.html",
            total_alerts=alert_store.count(conn),
            detect=metrics.detection_latency(conn),
            resolve=metrics.resolution_time(conn),
            accounts=metrics.top_accounts(conn),
            efficacy=metrics.rule_efficacy(conn),
            chart_data=chart_data,
            **shell(conn),
        )

    @app.route("/sources")
    def sources_page():

        conn = get_db()

        return render_template(
            "sources.html", sources=metrics.source_summary(conn), **shell(conn)
        )

    # -----------------------------------------
    # When there is nothing to show
    # -----------------------------------------

    @app.errorhandler(DatabaseNotFound)
    def _no_database(_error):
        return (
            render_template(
                "message.html",
                heading="No data yet",
                text="Run 'homesoc run' at least once, then reload.",
            ),
            503,
        )

    @app.errorhandler(DatabaseError)
    @app.errorhandler(sqlite3.Error)
    def _database_busy(_error):
        # A query-time database problem (a transient WAL lock, say) raises a
        # raw sqlite3 error rather than our DatabaseError; a read-only
        # dashboard should answer "try again", never a blank 500.
        return (
            render_template(
                "message.html",
                heading="Database not ready",
                text="The database could not be read just now. Try again in a moment.",
            ),
            503,
        )

    @app.errorhandler(Exception)
    def _unexpected(error):
        # Let normal HTTP responses (404 and the like) keep their handling.
        if isinstance(error, HTTPException):
            return error
        # Last resort: log it (the traceback reaches the journal) and show a
        # page, so one bad row or an unforeseen case never hard-fails the view.
        app.logger.exception("Unhandled error serving a page: %s", error)
        return (
            render_template(
                "message.html",
                heading="Something went wrong",
                text="That page could not be rendered. The error is in the logs.",
            ),
            500,
        )

    @app.errorhandler(404)
    def _not_found(_error):
        return (
            render_template(
                "message.html",
                heading="Not found",
                text="No such incident.",
            ),
            404,
        )

    return app


def _display(value) -> str:
    """A timestamp, as a datetime or a stored string, shortened for reading."""

    if value is None:
        return "\u2014"

    if hasattr(value, "strftime"):
        value = timefmt.to_db(value)

    return str(value)[:19].replace("T", " ")
