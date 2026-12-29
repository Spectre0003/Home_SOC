"""
Incident generation: one incident per alert.

Which alerts still need an incident is a question for the database, so
there is no state file to keep in step, and running this twice cannot
open a second incident for the same alert (roadmap defect D4).
"""

from __future__ import annotations

from contextlib import closing
from typing import List, NamedTuple

from homesoc.common.log import get_logger
from homesoc.db import incidents as incident_store
from homesoc.db import open_database, transaction
from homesoc.detect.rules import reason_for

logger = get_logger(__name__)


class IncidentResult(NamedTuple):
    """What one incident generation run produced."""

    created: List[str]
    total: int


def generate(config) -> IncidentResult:
    """Open an incident for every alert that has none."""

    with closing(open_database(config)) as conn:

        with transaction(conn):
            opened = incident_store.open_for_new_alerts(conn)

        total = sum(incident_store.count_by_status(conn).values())

    if opened:

        logger.info("New incidents created: %d", len(opened))

        for row in opened:
            logger.info(
                "  [%s] %s - %s",
                row["severity"],
                incident_store.incident_ref(row["id"]),
                reason_for(row["rule_id"]),
            )

    else:
        logger.info("No new alerts to convert into incidents")

    logger.info("Total incidents: %d", total)

    return IncidentResult(
        created=[incident_store.incident_ref(row["id"]) for row in opened],
        total=total,
    )
