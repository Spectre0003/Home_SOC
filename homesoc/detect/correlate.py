"""
Cross-platform authentication correlation.

N or more failed authentications followed by a success, within a time
window, from the same source and account, raises a correlated attack
alert.

Each success is compared only with the failures inside its own window,
found by binary search, instead of with every failure ever seen (roadmap
defect D11). Successes that follow the same failures are one finding: an
attacker who gets in and reconnects twice is one compromise, not three.
"""

from __future__ import annotations

import hashlib
from bisect import bisect_left
from contextlib import closing
from datetime import timedelta
from typing import Dict, List, NamedTuple, Optional, Tuple

from homesoc.common import store
from homesoc.common.log import get_logger
from homesoc.db import events as event_store
from homesoc.db import open_database
from homesoc.db.alerts import Alert
from homesoc.detect import rules
from homesoc.detect.alerting import record_alerts
from homesoc.ingest import current_database
from homesoc.parse.event import ACTION_SSH_LOGIN, ACTION_WINDOWS_LOGON, Event

logger = get_logger(__name__)


# Sudo events don't participate here, matching v1.0: this correlation
# is specifically "repeated remote authentication failures followed by
# a success", not privilege escalation on a box already reached.

_CORRELATABLE_ACTIONS = (ACTION_SSH_LOGIN, ACTION_WINDOWS_LOGON)


class CorrelationResult(NamedTuple):
    """What one correlation run found."""

    failed_events: int
    successful_events: int
    alerts: List[str]
    suppressed: int


# =============================================
# EVENT GATHERING
# =============================================


def gather_events(config) -> List[Event]:
    """Every correlatable authentication event, on both platforms."""

    with current_database(config) as conn:

        return event_store.query_events(conn, actions=_CORRELATABLE_ACTIONS)


# =============================================
# MATCHING
# =============================================


def matches(success: Event, failure: Event, window: timedelta) -> bool:
    """
    Whether *failure* belongs to the run leading up to *success*.

    A field only has to agree when it is known on both sides — an event
    with no source IP is not excluded from correlating with one that
    has it. That is v1.0's behaviour, carried through unchanged; it is
    what lets a Windows 4625 with no network address correlate with a
    subsequent 4624.
    """

    if failure.timestamp >= success.timestamp:
        return False

    if success.timestamp - failure.timestamp > window:
        return False

    if (
        success.known_source_ip
        and failure.known_source_ip
        and success.source.ip != failure.source.ip
    ):
        return False

    if (
        success.known_user
        and failure.known_user
        and success.user.name != failure.user.name
    ):
        return False

    return True


def fingerprint(success: Event, matching: List[Event]) -> str:
    """
    Stable identifier for one correlation.

    Built from the endpoints' own content-addressed event IDs rather
    than a hand-formatted string of fields. This is stable across runs
    precisely because the events feeding it are deduplicated — the
    same real attack produces the same success event, the same first
    failure, and the same last failure every time it's evaluated.
    """

    data = f"{success.event_id}|{matching[0].event_id}|{matching[-1].event_id}"

    return hashlib.sha256(data.encode()).hexdigest()


# =============================================
# CORRELATION
# =============================================


class Match(NamedTuple):
    """One success and the failures that led up to it."""

    success: Event
    failures: List[Event]


def find_matches(
    failures: List[Event],
    successes: List[Event],
    window: timedelta,
    min_failures: int,
) -> List[Match]:
    """
    Every success preceded by at least *min_failures* matching failures.

    Both lists must be in time order.
    """

    times = [failure.timestamp for failure in failures]

    found: List[Match] = []

    for success in successes:

        begin = bisect_left(times, success.timestamp - window)
        end = bisect_left(times, success.timestamp)

        matching = [
            failure
            for failure in failures[begin:end]
            if matches(success, failure, window)
        ]

        if len(matching) >= min_failures:
            found.append(Match(success, matching))

    return found


def group_matches(found: List[Match]) -> List[List[Match]]:
    """
    Combine matches for one user and source whose time spans overlap.

    A match spans from its first failure to its success. The next
    success overlaps when its own window reaches back into that span.
    """

    groups: List[List[Match]] = []

    latest: Dict[Tuple[Optional[str], Optional[str]], List[Match]] = {}

    for match in found:

        entity = (match.success.user.name, match.success.source.ip)

        group = latest.get(entity)

        if (
            group is not None
            and match.failures[0].timestamp <= group[-1].success.timestamp
        ):
            group.append(match)
            continue

        latest[entity] = [match]
        groups.append(latest[entity])

    return groups


def to_alert(group: List[Match]) -> Alert:
    """The alert describing one group of matches."""

    rule = rules.CORRELATED_COMPROMISE

    first = group[0].success

    user, ip = first.user.name, first.source.ip

    count = len(
        {failure.event_id for match in group for failure in match.failures}
    )

    return Alert(
        rule_id=rule.rule_id,
        entity_key=f"{user or 'unknown'}@{ip or 'unknown'}",
        window_start=group[0].failures[0].timestamp,
        last_event_at=group[-1].success.timestamp,
        severity=rule.severity.name,
        platform=rule.platform,
        event_count=count,
        message=(
            f"Authentication attack pattern detected: "
            f"{count} failed login attempts "
            f"followed by a successful login "
            f"for account {user or 'unknown'} "
            f"from {ip or 'unknown'}."
        ),
        user_name=user,
        source_ip=ip,
    )


def correlate(config) -> CorrelationResult:
    """Correlate authentication events and record any alerts."""

    gathered = gather_events(config)

    failures = [event for event in gathered if event.is_failure]

    successes = [event for event in gathered if event.is_success]

    logger.info("Failed authentication events:     %d", len(failures))
    logger.info("Successful authentication events: %d", len(successes))

    groups = group_matches(
        find_matches(
            failures,
            successes,
            config.correlation_window,
            config.get("correlation.min_failures"),
        )
    )

    # Correlations v1.2 reported are listed by fingerprint in
    # correlation_state.txt. They are stored like any other, but not
    # announced again. The file is only read; the database replaces it.

    reported = set(store.read_lines(config.correlation_state))

    alerts = []

    known = set()

    for group in groups:

        alert = to_alert(group)

        alerts.append(alert)

        if all(
            fingerprint(match.success, match.failures) in reported
            for match in group
        ):
            known.add(alert)

    with closing(open_database(config)) as conn:

        outcome = record_alerts(
            config, conn, alerts, already_reported=known.__contains__
        )

    return CorrelationResult(
        failed_events=len(failures),
        successful_events=len(successes),
        alerts=outcome.new,
        suppressed=outcome.unchanged,
    )
