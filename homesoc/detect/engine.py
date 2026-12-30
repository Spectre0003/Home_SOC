"""
The rule engine: stored events in, alerts out.

Nothing here knows about any particular attack. What to look for comes
from the rules (:mod:`homesoc.rules`); this module knows only the two
ways of looking, ``threshold`` and ``sequence``.

:func:`evaluate` is a pure function of a rule and a list of events, so a
rule can be tried out without a database.
"""

from __future__ import annotations

import re
import sqlite3
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import timedelta
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from homesoc.common.log import get_logger
from homesoc.db import alerts as alert_store
from homesoc.db import events as event_store
from homesoc.db import mutes as mute_store
from homesoc.db import timefmt, transaction
from homesoc.db.alerts import Alert
from homesoc.enrich import scoring
from homesoc.ingest import current_database
from homesoc.parse.event import PLATFORM_LINUX, PLATFORM_WINDOWS, Event
from homesoc.rules import loader
from homesoc.rules.model import FIELDS, TYPE_SEQUENCE, Rule

logger = get_logger(__name__)


UNKNOWN = "unknown"

# The values of a rule's group_by fields, for one event.
Entity = Tuple[Optional[str], ...]


class Outcome(NamedTuple):
    """What one detection run did."""

    new: List[str]
    updated: int
    unchanged: int
    muted: int = 0


# =============================================
# ALERTS
# =============================================


def entity_of(rule: Rule, event: Event) -> Entity:
    return tuple(FIELDS[name](event) for name in rule.group_by)


def _text(value) -> str:
    return UNKNOWN if value is None else str(value)


def _likely_source(events: List[Event]) -> Optional[str]:
    """
    The address most of the events came from.

    Lets an alert about a whole host be put with the others from the
    same attack. On a tie, the address seen first.
    """

    found = Counter(item.source.ip for item in events if item.source.ip)

    return found.most_common(1)[0][0] if found else None


def _alert(
    rule: Rule, entity: Entity, events: List[Event], number: int, count: int
) -> Alert:
    """
    *events* in time order, *number* the ones that count as evidence, and
    *count* what the message calls ``{count}``.
    """

    values = dict(zip(rule.group_by, entity))

    shown = {name: _text(value) for name, value in values.items()}

    # Replaced in one pass, so a "{count}" inside an account name taken
    # from a log is left as it is.

    message = re.sub(
        r"\{([^{}]*)\}",
        lambda found: {**shown, "count": str(count)}[found[1]],
        rule.message,
    )

    return Alert(
        rule_id=rule.rule_id,
        entity_key="@".join(shown.values()),
        window_start=events[0].timestamp,
        last_event_at=events[-1].timestamp,
        severity=rule.severity.name,
        platform=rule.platform or loader.PLATFORM_ANY,
        event_count=number,
        message=message,
        user_name=values.get("user.name"),
        source_ip=values.get("source.ip"),
        title=rule.title,
        technique=rule.technique,
        host=", ".join(sorted({item.host for item in events if item.host}))
        or None,
        likely_source=_likely_source(events),
    )


# =============================================
# THRESHOLD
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


def _threshold(rule: Rule, events: List[Event]) -> List[Alert]:

    grouped: Dict[Entity, List[Event]] = defaultdict(list)

    for event in events:

        if not rule.match.matches(event):
            continue

        entity = entity_of(rule, event)

        # "Five failures from an unknown address" says nothing about
        # any one address, so such events are left out.

        if None not in entity:
            grouped[entity].append(event)

    alerts = []

    for entity, entity_events in grouped.items():

        for burst in bursts(entity_events, rule.gap):

            length = burst[-1].timestamp - burst[0].timestamp

            if rule.lasting is not None and length < rule.lasting:
                continue

            if rule.distinct is None:
                count = len(burst)

            else:
                read = FIELDS[rule.distinct]
                count = len({read(event) for event in burst} - {None})

            if count >= rule.threshold:
                alerts.append(
                    _alert(rule, entity, burst, len(burst), count)
                )

    return alerts


# =============================================
# SEQUENCE
# =============================================


class Found(NamedTuple):
    """One completed sequence: the last event, and those before it."""

    then: Event
    first: List[Event]


def compatible(one: Entity, other: Entity) -> bool:
    """
    Whether two events can belong to the same entity.

    A field only has to agree when both events have it. A Windows 4625
    often has no network address, and must still count towards the 4624
    that follows it.
    """

    return all(a is None or b is None or a == b for a, b in zip(one, other))


def find_sequences(rule: Rule, events: List[Event]) -> List[Found]:
    """
    Every event matching ``then`` with enough ``first`` events before it.

    Only the events inside its own window are compared, found by binary
    search.
    """

    first = [
        (event, entity_of(rule, event))
        for event in events
        if rule.match.matches(event)
    ]

    times = [event.timestamp for event, _ in first]

    found = []

    for event in events:

        if not rule.then.matches(event):
            continue

        entity = entity_of(rule, event)

        begin = bisect_left(times, event.timestamp - rule.within)
        end = bisect_left(times, event.timestamp)

        before = [
            earlier
            for earlier, other in first[begin:end]
            if compatible(entity, other)
        ]

        if len(before) >= rule.threshold:
            found.append(Found(event, before))

    return found


def _sequence(rule: Rule, events: List[Event]) -> List[Alert]:

    # Sequences for one entity whose time spans overlap are one finding:
    # an attacker who gets in and reconnects twice is one compromise.

    groups: List[List[Found]] = []

    latest: Dict[Entity, List[Found]] = {}

    for item in find_sequences(rule, events):

        entity = entity_of(rule, item.then)

        group = latest.get(entity)

        if (
            group is not None
            and item.first[0].timestamp <= group[-1].then.timestamp
        ):
            group.append(item)
            continue

        latest[entity] = [item]
        groups.append(latest[entity])

    alerts = []

    for group in groups:

        before = {event.event_id: event for item in group for event in item.first}

        events = [*before.values(), *(item.then for item in group)]

        events.sort(key=lambda event: event.timestamp)

        alerts.append(
            _alert(
                rule,
                entity_of(rule, group[0].then),
                events,
                len(before),
                len(before),
            )
        )

    return alerts


# =============================================
# RUNNING
# =============================================


def evaluate(rule: Rule, events: List[Event]) -> List[Alert]:
    """Every alert *rule* raises over *events*, which must be in time order."""

    if rule.platform is not None:
        events = [item for item in events if item.platform == rule.platform]

    if rule.type == TYPE_SEQUENCE:
        return _sequence(rule, events)

    return _threshold(rule, events)


def _as_stored(alert: Alert) -> dict:
    """An alert with its times as the database has them."""

    return {
        **alert._asdict(),
        "window_start": timefmt.to_db(alert.window_start),
        "last_event_at": timefmt.to_db(alert.last_event_at),
    }


def record_alerts(
    conn: sqlite3.Connection, alerts: Iterable[Alert]
) -> Outcome:
    """Store alerts, and announce the new ones that are not muted."""

    new: List[str] = []

    updated = unchanged = muted = 0

    mutes = mute_store.all_mutes(conn)

    with transaction(conn):

        for alert in alerts:

            result = alert_store.record(conn, alert)

            if result == alert_store.UPDATED:
                updated += 1
                logger.debug("Updated: %s", alert.message)

            elif result == alert_store.UNCHANGED:
                unchanged += 1

            elif mute_store.is_muted(mutes, _as_stored(alert)):
                muted += 1
                logger.debug("Muted: %s", alert.message)

            else:
                new.append(alert.message)

    for message in new:
        logger.warning("ALERT %s", message)

    return Outcome(
        new=new, updated=updated, unchanged=unchanged, muted=muted
    )


def _log_activity(conn: sqlite3.Connection, events: List[Event]) -> None:
    """What is stored, for context. None of this is a finding."""

    for platform, kind, label in (
        (PLATFORM_LINUX, event_store.OBSERVED_SUDO_COMMAND, "sudo commands"),
        (
            PLATFORM_WINDOWS,
            event_store.OBSERVED_PRIVILEGED_LOGON,
            "privileged logons",
        ),
    ):
        mine = [event for event in events if event.platform == platform]

        logger.info(
            "%-8s %d failed, %d successful, %d %s",
            f"{platform}:",
            sum(event.is_failure for event in mine),
            sum(event.is_success for event in mine),
            event_store.count_observations(conn, kind),
            label,
        )


def run(config, platform: Optional[str] = None) -> Outcome:
    """
    Run the enabled rules over every stored event.

    *platform* limits the run to rules for that platform; ``any`` means
    the rules that look across all of them.
    """

    # Before opening the database: with an invalid rule, nothing runs.

    rules = [rule for rule in loader.load(config) if rule.enabled]

    if platform is not None:

        rules = [
            rule
            for rule in rules
            if (rule.platform or loader.PLATFORM_ANY) == platform
        ]

    with current_database(config) as conn:

        events = event_store.query_events(conn)

        _log_activity(conn, events)

        alerts: List[Alert] = []

        for rule in rules:

            raised = evaluate(rule, events)

            logger.debug("%s: %d finding(s)", rule.rule_id, len(raised))

            alerts.extend(raised)

        outcome = record_alerts(conn, alerts)

        with transaction(conn):
            scoring.update_all(conn, config.context)

    logger.info(
        "%d rule(s) run. Alerts: %d new, %d muted, %d updated, %d already known",
        len(rules),
        len(outcome.new),
        outcome.muted,
        outcome.updated,
        outcome.unchanged,
    )

    return outcome
