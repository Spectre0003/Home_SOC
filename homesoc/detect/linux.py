"""
Linux authentication log analysis.

Reads normalized events from the database. Finding files, parsing them
and removing duplicates all happen once, in ``homesoc.ingest``, so this
module only decides what the stored events mean.

Thresholds are unchanged from v1.0, but apply to one burst of activity
(``detection.burst_gap_minutes``) instead of to all history.
"""

from __future__ import annotations

from collections import Counter
from contextlib import closing
from typing import List, NamedTuple

from homesoc.common.log import get_logger
from homesoc.db import events as event_store
from homesoc.db import open_database
from homesoc.detect import rules
from homesoc.detect.alerting import (
    host_of,
    record_alerts,
    threshold_alerts,
)
from homesoc.ingest import current_database
from homesoc.parse.event import (
    ACTION_SSH_LOGIN,
    ACTION_SUDO_AUTH,
    PLATFORM_LINUX,
)

logger = get_logger(__name__)


class LinuxResult(NamedTuple):
    """What one analysis run found."""

    failed_logins: int
    successful_logins: int
    sudo_commands: int
    sudo_failures: int
    failed_by_ip: Counter
    alerts: List[str]  # new this run
    files_read: int


def analyze(config) -> LinuxResult:
    """Analyze stored Linux authentication events and record any alerts."""

    with current_database(config) as conn:

        stored = event_store.query_events(conn, platform=PLATFORM_LINUX)

        sudo_commands = event_store.count_observations(
            conn, event_store.OBSERVED_SUDO_COMMAND
        )

        files = event_store.count_files(conn, PLATFORM_LINUX)

    failed = [
        event for event in stored
        if event.event.action == ACTION_SSH_LOGIN and event.is_failure
    ]

    succeeded = [
        event for event in stored
        if event.event.action == ACTION_SSH_LOGIN and event.is_success
    ]

    sudo_failures = [
        event for event in stored
        if event.event.action == ACTION_SUDO_AUTH
    ]

    failed_by_ip: Counter = Counter()

    for event in failed:

        if event.known_source_ip:
            failed_by_ip[event.source.ip] += 1

    # -----------------------------------------
    # Findings
    # -----------------------------------------

    logger.info("Linux events stored:  %d (from %d file(s))", len(stored), files)
    logger.info("Failed logins:        %d", len(failed))
    logger.info("Successful logins:    %d", len(succeeded))
    logger.info("Sudo commands:        %d", sudo_commands)
    logger.info("Sudo auth failures:   %d", len(sudo_failures))

    for ip, count in failed_by_ip.most_common():
        logger.info("  %s: %d failed attempt(s)", ip, count)

    for event in failed + succeeded + sudo_failures:
        logger.debug("%s", event.raw)

    # -----------------------------------------
    # Detection rules
    # -----------------------------------------

    gap = config.burst_gap

    alerts = threshold_alerts(
        rules.LINUX_FAILED_LOGINS,
        failed,
        key=host_of,
        threshold=config.get("detection.linux.failed_login_threshold"),
        gap=gap,
        message=lambda host, count: (
            f"Multiple failed login attempts detected ({count} attempts)."
        ),
    )

    alerts += threshold_alerts(
        rules.LINUX_BRUTE_FORCE_SOURCE,
        failed,
        key=lambda event: event.source.ip,
        threshold=config.get("detection.linux.bruteforce_per_ip_threshold"),
        gap=gap,
        message=lambda ip, count: (
            f"Brute-force activity detected from {ip} "
            f"({count} failed login attempts)."
        ),
        source_ip=True,
    )

    alerts += threshold_alerts(
        rules.LINUX_SUDO_FAILURE,
        sudo_failures,
        key=host_of,
        threshold=1,
        gap=gap,
        message=lambda host, count: "Sudo authentication failure detected.",
    )

    with closing(open_database(config)) as conn:
        outcome = record_alerts(config, conn, alerts)

    return LinuxResult(
        failed_logins=len(failed),
        successful_logins=len(succeeded),
        sudo_commands=sudo_commands,
        sudo_failures=len(sudo_failures),
        failed_by_ip=failed_by_ip,
        alerts=outcome.new,
        files_read=files,
    )
