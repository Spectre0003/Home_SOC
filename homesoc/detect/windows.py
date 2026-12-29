"""
Windows Security log analysis.

Reads normalized events from the database. Up to v1.2 this looked only
at the newest collected file, which became wrong once collection was
incremental: failures split across two pulls were never added together,
so an account could be attacked slowly without reaching a threshold.
Every stored event now counts, as it always has on the Linux side.
"""

from __future__ import annotations

from collections import Counter
from typing import List, NamedTuple

from homesoc.common import store
from homesoc.common.log import get_logger
from homesoc.db import events as event_store
from homesoc.ingest import current_database
from homesoc.parse.event import PLATFORM_WINDOWS

logger = get_logger(__name__)


class WindowsResult(NamedTuple):
    """What one Windows analysis run found."""

    successful_logins: int
    failed_logins: int
    privileged_logins: int
    failed_by_account: Counter
    alerts: List[str]
    files_read: int


def analyze(config) -> WindowsResult:
    """Analyze stored Windows logon events and append any alerts."""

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

    alerts: List[str] = []

    failed_threshold = config.get("detection.windows.failed_login_threshold")

    account_threshold = config.get(
        "detection.windows.failed_per_account_threshold"
    )

    # Rule 1 — multiple failed logins overall

    if len(failed) >= failed_threshold:

        alerts.append(
            f"Multiple Windows failed login attempts detected "
            f"({len(failed)} attempts)."
        )

    # Rule 2 — repeated failures against one account

    for account, count in failed_by_account.items():

        if count >= account_threshold:

            alerts.append(
                f"Repeated failed Windows logins detected for account "
                f"{account} ({count} attempts)."
            )

    # Rules 3 and 4 were informational in v1.0 and wrote no alert.

    if succeeded:
        logger.debug(
            "Successful Windows login activity detected (%d events)",
            len(succeeded),
        )

    if privileged_logins:
        logger.debug(
            "Windows privileged logon activity detected (%d events)",
            privileged_logins,
        )

    for alert in alerts:
        logger.warning("ALERT %s", alert)

    if alerts:

        store.append_alerts(config.alert_log, alerts)

        logger.info(
            "Wrote %d alert(s) to %s", len(alerts), config.alert_log.name
        )

    else:
        logger.info("No Windows alerts generated")

    return WindowsResult(
        successful_logins=len(succeeded),
        failed_logins=len(failed),
        privileged_logins=privileged_logins,
        failed_by_account=failed_by_account,
        alerts=alerts,
        files_read=files,
    )
