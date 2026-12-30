"""
Risk scores.

A severity says how serious a kind of finding is. It is the same for a
failed login as root on the server and one as a guest on a test machine.
The risk score, from 0 to 100, also counts what is known about the
machine, the account and the source.

It is a plain sum: a starting value for the severity, plus or minus a
few points for each fact. The facts are stored with the score, so it can
always be explained. The points are a judgement, not a measurement.

A score only changes the order things are looked at. It never hides an
alert, because the facts can mislead: an attacker who got in weeks ago
is by now a usual source.
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Mapping, Optional, Tuple

from homesoc.common.log import get_logger
from homesoc.common.patterns import SCOPE_PUBLIC, scope_of
from homesoc.db import alerts as alert_store
from homesoc.db import events as event_store
from homesoc.db import timefmt
from homesoc.enrich.context import HIGH, LOW, Context

logger = get_logger(__name__)


Factor = Tuple[str, int]

SEVERITY_POINTS = {
    "INFO": 10,
    "LOW": 25,
    "MEDIUM": 45,
    "HIGH": 65,
    "CRITICAL": 85,
}

IMPORTANT_MACHINE = 10
UNIMPORTANT_MACHINE = -10
PRIVILEGED_ACCOUNT = 10
PUBLIC_SOURCE = 10
BLOCKED_SOURCE = 20
REPEAT_SOURCE = 10
NEW_SOURCE = 5
USUAL_SOURCE = -15

# Alerts serious enough to count against their source later on. One attack
# raises several alerts at about the same time; those do not count
# against each other.
SERIOUS = ("HIGH", "CRITICAL")
SEPARATE_ATTACK = timedelta(hours=1)

# =============================================
# HISTORY
# =============================================

SOURCE_NEW = "new"
SOURCE_SEEN = "seen"
SOURCE_USUAL = "usual"
SOURCE_UNKNOWN = "unknown"

# Successful logins on this many earlier days make a source usual. Days,
# not logins: one evening of activity should not be enough.
USUAL_DAYS = 3

# With less history than this before an alert, every source would be new.
MIN_HISTORY = timedelta(days=1)


def source_history(conn: sqlite3.Connection, alert: Mapping) -> str:
    """
    What was known about the alert's source before the alert began.

    If the alert is about one account, only that account's logins make
    the source usual.
    """

    if alert["source_ip"] is None:
        return SOURCE_UNKNOWN

    before = alert["window_start"]

    oldest = event_store.oldest_time(conn)

    if oldest is None or (
        timefmt.from_db(before) - timefmt.from_db(oldest) < MIN_HISTORY
    ):
        return SOURCE_UNKNOWN

    seen, days = event_store.source_activity(
        conn, alert["source_ip"], alert["user_name"], before
    )

    if days >= USUAL_DAYS:
        return SOURCE_USUAL

    return SOURCE_SEEN if seen else SOURCE_NEW


def is_repeat_source(alert: Mapping, others: List[Mapping]) -> bool:
    """
    Whether the alert's source was behind an earlier, serious alert.

    Alerts judged to be false positives are not held against it.
    """

    if alert["source_ip"] is None:
        return False

    limit = timefmt.to_db(
        timefmt.from_db(alert["window_start"]) - SEPARATE_ATTACK
    )

    return any(
        other["source_ip"] == alert["source_ip"]
        and other["severity"] in SERIOUS
        and other["resolution"] != "false_positive"
        and other["last_event_at"] < limit
        for other in others
    )


# =============================================
# SCORING
# =============================================


def score(
    alert: Mapping, context: Context, repeat_source: bool = False
) -> Tuple[int, List[Factor]]:
    """
    The risk score of an alert, and the factors that add up to it.

    *repeat_source* is the result of :func:`is_repeat_source`. It rules
    out trust in a usual source: someone who guessed a password and kept
    using it has regular logins too.
    """

    severity = alert["severity"]

    factors: List[Factor] = [
        (f"{severity.lower()} severity", SEVERITY_POINTS[severity])
    ]

    machines = [
        asset
        for asset in map(
            context.asset_for_host, (alert["host"] or "").split(", ")
        )
        if asset is not None
    ]

    important = [asset for asset in machines if asset.criticality == HIGH]

    if important:
        factors.append(
            (f"important machine ({important[0].name})", IMPORTANT_MACHINE)
        )

    elif machines and all(asset.criticality == LOW for asset in machines):
        factors.append(
            (f"unimportant machine ({machines[0].name})", UNIMPORTANT_MACHINE)
        )

    if context.is_privileged(alert["user_name"]):
        factors.append(
            (f"privileged account ({alert['user_name']})", PRIVILEGED_ACCOUNT)
        )

    reason = context.blocked_reason(alert["source_ip"])

    if reason is not None:
        factors.append(
            (f"blocklisted source{f' ({reason})' if reason else ''}", BLOCKED_SOURCE)
        )

    if scope_of(alert["source_ip"]) == SCOPE_PUBLIC:
        factors.append(("source on the internet", PUBLIC_SOURCE))

    if repeat_source:
        factors.append(("source of an earlier attack", REPEAT_SOURCE))

    elif alert["source_history"] == SOURCE_NEW:
        factors.append(("source never seen before", NEW_SOURCE))

    elif alert["source_history"] == SOURCE_USUAL:
        factors.append(("source with regular logins", USUAL_SOURCE))

    total = sum(points for _, points in factors)

    return max(0, min(total, 100)), factors


def explain(factors: List[Factor]) -> str:
    """Factors as one line: ``high severity 65, privileged account +10``."""

    text = ", ".join(
        f"{fact} {points}" if index == 0 else f"{fact} {points:+d}"
        for index, (fact, points) in enumerate(factors)
    )

    over = sum(points for _, points in factors) > 100

    return f"{text} (limited to 100)" if over else text


def factors_of(row: Mapping) -> List[Factor]:
    """The stored factors of an alert or incident row."""

    return [tuple(item) for item in json.loads(row["risk_factors"])]


def update_all(conn: sqlite3.Connection, context: Context) -> int:
    """
    Score every stored alert. Returns how many scores changed.

    All of them, not only new ones, so that describing a machine in
    config.yaml takes effect on the alerts already there. The caller
    owns the transaction.
    """

    changed = 0

    rows = alert_store.all_alerts(conn)

    by_source: Dict[str, List[Mapping]] = defaultdict(list)

    for row in rows:
        by_source[row["source_ip"]].append(row)

    for row in rows:

        history: Optional[str] = row["source_history"]

        if history is None:
            history = source_history(conn, row)

        risk, factors = score(
            {**dict(row), "source_history": history},
            context,
            is_repeat_source(row, by_source[row["source_ip"]]),
        )

        text = json.dumps(factors)

        if (history, risk, text) != (
            row["source_history"], row["risk"], row["risk_factors"]
        ):
            alert_store.set_risk(conn, row["id"], history, risk, text)
            changed += 1

    logger.debug("Risk scores changed: %d", changed)

    return changed
