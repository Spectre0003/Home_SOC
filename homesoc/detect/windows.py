"""
Windows Security log analysis.

Reads normalized events from the database. Up to v1.2 this looked only
at the newest collected file, which became wrong once collection was
incremental: failures split across two pulls were never added together,
so an account could be attacked slowly without reaching a threshold.
Stored events are now counted per burst of activity, whichever pulls
they arrived in.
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
from homesoc.parse.event import PLATFORM_WINDOWS

logger = get_logger(__name__)


class WindowsResult(NamedTuple):
    """What one Windows analysis run found."""

    successful_logins: int
    failed_logins: int
    privileged_logins: int
    failed_by_account: Counter
    alerts: List[str]  # new this run
    files_read: int


def analyze(config) -> WindowsResult:
    """Analyze stored Windows logon events and record any alerts."""

    with current_database(config) as conn:

        stored = event_store.query_events(conn, platform=PLATFORM_WINDOWS)

        # 4672 is not an Event; see homesoc.parse.windows.

        privileged_logins = event_store.count_observations(
            conn, event_store.OBSERVED_PRIVILEGED_LOGON
        )

        files = event_store.count_files(conn, PLATFORM_WINDOWS)

    failed = [event for event in stored if event.is_failure]

    succeeded = [event for event in stored if event.is_success]

    failed_by_account: Counter = Counter()

    for event in failed:

        if event.known_user:
            failed_by_account[event.user.name] += 1

    # -----------------------------------------
    # Findings
    # -----------------------------------------

    logger.info("Windows events stored: %d (from %d file(s))", len(stored), files)
    logger.info("Successful logins:    %d", len(succeeded))
    logger.info("Failed logins:        %d", len(failed))
    logger.info("Privileged logons:    %d", privileged_logins)

    for event in failed + succeeded:

        logger.debug(
            "account=%s ip=%s logon_type=%s outcome=%s status=%s/%s",
            event.user.name,
            event.source.ip,
            event.logon_type,
            event.event.outcome,
            event.status,
            event.sub_status,
        )

    for account, count in failed_by_account.most_common():
        logger.info("  %s: %d failed attempt(s)", account, count)

    # -----------------------------------------
    # Detection rules
    # -----------------------------------------

    gap = config.burst_gap

    alerts = threshold_alerts(
        rules.WINDOWS_FAILED_LOGONS,
        failed,
        key=host_of,
        threshold=config.get("detection.windows.failed_login_threshold"),
        gap=gap,
        message=lambda host, count: (
            f"Multiple Windows failed login attempts detected "
            f"({count} attempts)."
        ),
    )

    alerts += threshold_alerts(
        rules.WINDOWS_FAILED_ACCOUNT,
        failed,
        key=lambda event: event.user.name,
        threshold=config.get("detection.windows.failed_per_account_threshold"),
        gap=gap,
        message=lambda account, count: (
            f"Repeated failed Windows logins detected for account "
            f"{account} ({count} attempts)."
        ),
        user_name=True,
    )

    with closing(open_database(config)) as conn:
        outcome = record_alerts(config, conn, alerts)

    return WindowsResult(
        successful_logins=len(succeeded),
        failed_logins=len(failed),
        privileged_logins=privileged_logins,
        failed_by_account=failed_by_account,
        alerts=outcome.new,
        files_read=files,
    )
