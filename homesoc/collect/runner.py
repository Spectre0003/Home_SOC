"""
Collecting from every configured source, and recording how it went.

One source failing does not stop the others.
"""

from __future__ import annotations

from contextlib import closing
from pathlib import Path
from typing import List, NamedTuple

from homesoc.collect import CollectionError, linux, windows
from homesoc.common.log import get_logger
from homesoc.db import health, open_database, transaction
from homesoc.db.health import Source
from homesoc.parse.event import PLATFORM_LINUX, PLATFORM_WINDOWS

logger = get_logger(__name__)


class CollectionResult(NamedTuple):
    """What one collection produced."""

    files: List[Path]
    failed: List[str]   # names of sources


def sources(config) -> List[Source]:
    """Every source that should be collected from."""

    found = [Source(PLATFORM_LINUX, "this server")]

    if config.windows_host:
        found.append(Source(PLATFORM_WINDOWS, config.windows_host))

    return found


def watched(config) -> List[Source]:
    """Everything whose failure someone should hear about."""

    return [*sources(config), health.DETECTION]


def collect_all(config) -> CollectionResult:
    """Collect from every source."""

    files: List[Path] = []
    failed: List[str] = []

    for source in sources(config):

        collector = linux if source.collector == PLATFORM_LINUX else windows

        problem = None

        try:
            files += collector.collect(config)

        except CollectionError as error:

            # On one line, and without what a library adds after it.

            problem = " ".join(str(error).split())[:500]

            logger.error("Collecting from %s failed: %s", source.name, problem)
            failed.append(source.name)

        with closing(open_database(config)) as conn, transaction(conn):

            if problem is None:
                health.record_success(conn, source)
            else:
                health.record_failure(conn, source, problem)

    return CollectionResult(files, failed)
