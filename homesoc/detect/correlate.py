"""
Cross-platform authentication correlation.

N or more failed authentications followed by a success, within a time
window, from the same source and account, raises a correlated attack
alert.

Events come from the database, already deduplicated, and in a stable
order. That stability matters: a correlation's fingerprint is built from
the content-addressed IDs of its success, first failure and last
failure, so the same attack produces the same fingerprint every run and
is reported once.
"""

from __future__ import annotations

import hashlib
from datetime import timedelta
from typing import List, NamedTuple

from homesoc.common import store
from homesoc.common.log import get_logger
from homesoc.db import events as event_store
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


def correlate(config) -> CorrelationResult:
    """Correlate authentication events and append any new alerts."""

    gathered = gather_events(config)

    failures = sorted(
        (event for event in gathered if event.is_failure),
        key=lambda event: event.timestamp,
    )

    successes = sorted(
        (event for event in gathered if event.is_success),
        key=lambda event: event.timestamp,
    )

    logger.info("Failed authentication events:     %d", len(failures))
    logger.info("Successful authentication events: %d", len(successes))

    state = store.StateFile(config.correlation_state)

    window = config.correlation_window

    min_failures = config.get("correlation.min_failures")

    alerts: List[str] = []

    suppressed = 0

    for success in successes:

        matching = [
            failure
            for failure in failures
            if matches(success, failure, window)
        ]

        if len(matching) < min_failures:
            continue

        key = fingerprint(success, matching)

        if key in state:
            suppressed += 1
            continue

        state.add(key)

        alert = (
            f"Authentication attack pattern detected: "
            f"{len(matching)} failed login attempts "
            f"followed by a successful login "
            f"for account {success.user.name or 'unknown'} "
            f"from {success.source.ip or 'unknown'}."
        )

        logger.warning("ALERT %s", alert)

        alerts.append(alert)

    # -----------------------------------------
    # Persist
    # -----------------------------------------

    if alerts:

        store.append_alerts(config.alert_log, alerts)

        state.flush()

        logger.info(
            "Wrote %d correlation alert(s) to %s",
            len(alerts),
            config.alert_log.name,
        )

    else:
        logger.info("No new correlated authentication attacks detected")

    if suppressed:
        logger.info(
            "%d correlation(s) already reported and suppressed", suppressed
        )

    return CorrelationResult(
        failed_events=len(failures),
        successful_events=len(successes),
        alerts=alerts,
        suppressed=suppressed,
    )
