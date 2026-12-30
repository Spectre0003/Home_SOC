"""
Alert summary: totals, severity breakdown, top sources, recent alerts.
"""

from __future__ import annotations

from contextlib import closing
from typing import Dict, List, NamedTuple, Optional, Tuple

from homesoc.common import patterns
from homesoc.common.log import get_logger
from homesoc.common.severity import Severity
from homesoc.db import alerts as alert_store
from homesoc.db import open_database

logger = get_logger(__name__)


TOP_SOURCES = 10


class SummaryResult(NamedTuple):
    """Aggregated view of the stored alerts."""

    total: int
    by_severity: Dict[str, int]
    by_ip: List[Tuple[str, int]]
    recent: List[Tuple[str, str]]


def summarize(config, recent_limit: Optional[int] = None) -> SummaryResult:
    """Summarise every stored alert."""

    if recent_limit is None:
        recent_limit = config.get("reporting.recent_limit")

    with closing(open_database(config)) as conn:

        by_severity = alert_store.count_by_severity(conn)

        by_ip = alert_store.top_sources(conn, TOP_SOURCES)

        recent = [
            (row["severity"], row["message"])
            for row in alert_store.recent(conn, recent_limit)
        ]

    total = sum(by_severity.values())

    if not total:
        logger.info("No alerts recorded")
        return SummaryResult(0, {}, [], [])

    logger.info("Total alerts: %d", total)

    for severity in sorted(Severity, reverse=True):

        if severity.name in by_severity:
            logger.info("  %-8s %d", severity.name, by_severity[severity.name])

    if by_ip:

        logger.info("Top source IPs:")

        for ip, count in by_ip:

            public = patterns.scope_of(ip) == patterns.SCOPE_PUBLIC

            origin = "  (external)" if public else ""

            logger.info("  %-16s %d alert(s)%s", ip, count, origin)

    else:
        logger.info("No source IPs identified")

    logger.info("Latest %d alert(s), newest first:", len(recent))

    for severity_name, message in recent:
        logger.info("  [%s] %s", severity_name, message)

    return SummaryResult(total, by_severity, by_ip, recent)
