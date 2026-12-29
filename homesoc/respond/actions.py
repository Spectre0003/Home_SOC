"""
Automated response: simulated, log-only.

Qualifying incidents get an action record. Nothing is enforced: no
firewall rule, no ``hosts.deny`` entry, no system change of any kind.
The stage demonstrates the step from detection to response, and the
database accepts no status other than ``simulated``.

An incident qualifies if its severity is in ``response.severities`` and
it has a source address to act on.
"""

from __future__ import annotations

from contextlib import closing
from typing import List, NamedTuple

from homesoc.common.log import get_logger
from homesoc.db import incidents as incident_store
from homesoc.db import open_database, transaction

logger = get_logger(__name__)


class ResponseResult(NamedTuple):
    """What one response run produced."""

    actions: List[str]
    not_qualifying: int
    no_target: int


def respond(config) -> ResponseResult:
    """Record a simulated action for each qualifying incident."""

    severities = config.response_severities

    action_type = config.get("response.action_type")

    recorded = []

    not_qualifying = 0

    no_target: List[str] = []

    with closing(open_database(config)) as conn, transaction(conn):

        for row in incident_store.awaiting_action(conn, action_type):

            ref = incident_store.incident_ref(row["id"])

            if row["severity"] not in severities:
                not_qualifying += 1
                continue

            if not row["source_ip"]:
                no_target.append(ref)
                continue

            action_id = incident_store.add_action(
                conn, row["id"], action_type, row["source_ip"]
            )

            recorded.append(
                (incident_store.action_ref(action_id), row["source_ip"], ref)
            )

    if recorded:

        logger.info("New response actions generated: %d", len(recorded))

        for action, target, ref in recorded:
            logger.info(
                "  [SIMULATED] %s - %s %s (incident %s)",
                action,
                action_type,
                target,
                ref,
            )

    else:
        logger.info("No new incidents required a response action")

    if no_target:
        logger.warning(
            "No action possible without a source IP: %s", ", ".join(no_target)
        )

    if not_qualifying:
        logger.info(
            "Incidents not meeting response criteria: %d", not_qualifying
        )

    return ResponseResult(
        actions=[action for action, _, _ in recorded],
        not_qualifying=not_qualifying,
        no_target=len(no_target),
    )
