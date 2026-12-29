"""
Turning events into alerts: shared by every detector.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from datetime import timedelta
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional

from homesoc.common import store
from homesoc.common.log import get_logger
from homesoc.db import alerts as alert_store
from homesoc.db import transaction
from homesoc.db.alerts import Alert
from homesoc.detect.rules import Rule
from homesoc.parse.event import Event

logger = get_logger(__name__)


class Outcome(NamedTuple):
    """What recording a batch of alerts did."""

    new: List[str]
    updated: int
    unchanged: int


# =============================================
# BURSTS
# =============================================


def bursts(events: Iterable[Event], gap: timedelta) -> List[List[Event]]:
    """
    Split time-ordered events wherever they pause for longer than *gap*.

    Counting over all history means a threshold, once crossed, stays
    crossed forever. Fixed clock windows avoid that but cut an attack
    in two when it straddles a boundary. A burst has neither problem:
    it starts at its first event and lasts as long as the activity does.
    """

    found: List[List[Event]] = []

    for event in events:

        if found and event.timestamp - found[-1][-1].timestamp <= gap:
            found[-1].append(event)

        else:
            found.append([event])

    return found


def threshold_alerts(
    rule: Rule,
    events: Iterable[Event],
    *,
    key: Callable[[Event], Optional[str]],
    threshold: int,
    gap: timedelta,
    message: Callable[[str, int], str],
    user_name: bool = False,
    source_ip: bool = False,
) -> List[Alert]:
    """
    One alert per burst of at least *threshold* events for one entity.

    *key* names the entity an event belongs to; events it maps to None
    are left out. *user_name* and *source_ip* say which field of the
    alert, if any, the entity is.
    """

    grouped: Dict[str, List[Event]] = defaultdict(list)

    for event in events:

        entity = key(event)

        if entity is not None:
            grouped[entity].append(event)

    return [
        Alert(
            rule_id=rule.rule_id,
            entity_key=entity,
            window_start=burst[0].timestamp,
            last_event_at=burst[-1].timestamp,
            severity=rule.severity.name,
            platform=rule.platform,
            event_count=len(burst),
            message=message(entity, len(burst)),
            user_name=entity if user_name else None,
            source_ip=entity if source_ip else None,
        )
        for entity, entity_events in grouped.items()
        for burst in bursts(entity_events, gap)
        if len(burst) >= threshold
    ]


def host_of(event: Event) -> str:
    """Entity key for rules about a whole machine."""

    return event.host or "unknown"


# =============================================
# RECORDING
# =============================================


def record_alerts(
    config,
    conn: sqlite3.Connection,
    alerts: Iterable[Alert],
    already_reported: Callable[[Alert], bool] = lambda alert: False,
) -> Outcome:
    """
    Store alerts, and announce the ones not seen before.

    New alerts are also appended to ``alerts.log``, which the incident,
    summary and dashboard stages still read until pass 3d. That write is
    the last step inside the transaction, so if it fails the alerts are
    not stored either and the next run reports them.

    *already_reported* marks findings announced before the database
    existed. They are stored, but not announced a second time.
    """

    new: List[str] = []

    updated = unchanged = 0

    with transaction(conn):

        for alert in alerts:

            result = alert_store.record(conn, alert)

            if result == alert_store.UPDATED:
                updated += 1
                logger.debug("Updated: %s", alert.message)

            elif result == alert_store.UNCHANGED or already_reported(alert):
                unchanged += 1

            else:
                new.append(alert.message)

        store.append_alerts(config.alert_log, new)

    for message in new:
        logger.warning("ALERT %s", message)

    logger.info(
        "Alerts: %d new, %d updated, %d already known",
        len(new),
        updated,
        unchanged,
    )

    return Outcome(new=new, updated=updated, unchanged=unchanged)
