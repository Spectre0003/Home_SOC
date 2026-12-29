"""
Linux authentication log analysis.

Reads normalized events from the database. Finding files, parsing them
and removing duplicates all happen once, in ``homesoc.ingest``, so this
module only decides what the stored events mean.

Thresholds and alert wording are unchanged from v1.0.
"""

from __future__ import annotations

from collections import Counter
from typing import List, NamedTuple

from homesoc.common import store
from homesoc.common.log import get_logger
from homesoc.db import events as event_store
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
    alerts: List[str]
    files_read: int


def analyze(config) -> LinuxResult:
    """Analyze stored Linux authentication events and append any alerts."""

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

    alerts: List[str] = []

    failed_threshold = config.get("detection.linux.failed_login_threshold")

    ip_threshold = config.get("detection.linux.bruteforce_per_ip_threshold")

    # Rule 1 — multiple failed logins overall

    if len(failed) >= failed_threshold:

        alerts.append("Multiple failed login attempts detected.")

    # Rule 2 — brute force from a single source

    for ip, count in failed_by_ip.items():

        if count >= ip_threshold:

            alerts.append(
                f"Brute-force activity detected from {ip} "
                f"({count} failed login attempts)."
            )

    # Rule 3 — sudo authentication failure

    if sudo_failures:

        alerts.append("Sudo authentication failure detected.")

    # Rules 4 and 5 were informational in v1.0 and wrote no alert.

    if succeeded:
        logger.debug("Successful SSH/login activity detected.")

    if sudo_commands:
        logger.debug("Sudo command execution detected.")

    for alert in alerts:
        logger.warning("ALERT %s", alert)

    if alerts:

        store.append_alerts(config.alert_log, alerts)

        logger.info("Wrote %d alert(s) to %s", len(alerts), config.alert_log.name)

    else:
        logger.info("No Linux alerts generated")

    return LinuxResult(
        failed_logins=len(failed),
        successful_logins=len(succeeded),
        sudo_commands=sudo_commands,
        sudo_failures=len(sudo_failures),
        failed_by_ip=failed_by_ip,
        alerts=alerts,
        files_read=files,
    )
