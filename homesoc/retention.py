"""
Deleting old events and collected log files.

Two limits, both from configuration:

    retention.events_days   events and observations in the database
    retention.files_days    collected log files on disk

Alerts, incidents and response actions are never deleted. They carry
their own account, source, counts and times, so they still make sense
once the events behind them are gone.

``homesoc run`` does this once a day, unless ``retention.automatic`` is
false, and ``homesoc db prune`` at any time.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, NamedTuple, Optional, Tuple

from homesoc.common.log import get_logger
from homesoc.db import open_database, state, timefmt, transaction

logger = get_logger(__name__)


_COLLECTED_NAME = re.compile(
    r"^(?P<kind>auth|windows|journal)_"
    r"(?P<stamp>\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.log$"
)


class PruneResult(NamedTuple):
    """What was deleted, or would be in a dry run."""

    events: int
    observations: int
    files: int
    file_bytes: int
    not_ingested: int


# =============================================
# FILES
# =============================================


def _expired_files(log_dir: Path, cutoff: datetime) -> List[Path]:
    """Collected files whose name dates them before *cutoff*."""

    found: List[Path] = []

    for path in sorted(log_dir.iterdir()):

        match = _COLLECTED_NAME.match(path.name)

        if match is None or not path.is_file():
            continue

        try:
            stamp = datetime.strptime(
                match.group("stamp"), "%Y-%m-%d_%H-%M-%S"
            )

        except ValueError:
            continue

        if stamp.astimezone() < cutoff:
            found.append(path)

    return found


def _is_ingested(conn: sqlite3.Connection, path: Path) -> bool:
    """
    Whether everything in *path* is in the database.

    Journal dumps are never ingested, so there is nothing to wait for.
    """

    if path.name.startswith("journal_"):
        return True

    row = conn.execute(
        "SELECT size_bytes FROM collected_files WHERE name = ?", (path.name,)
    ).fetchone()

    return row is not None and row["size_bytes"] == path.stat().st_size


# =============================================
# PRUNE
# =============================================


def prune(
    config, *, dry_run: bool = False, now: Optional[datetime] = None
) -> PruneResult:
    """
    Delete everything past its retention limit.

    A log file that has not been ingested is kept whatever its age,
    because it may be the only copy of what is in it.

    The event cutoff is stored, and ingest skips events older than it.
    Otherwise a log that still holds old lines would bring back at the
    next run what was just deleted.
    """

    now = now or datetime.now(timezone.utc)

    event_cutoff = now - timedelta(days=config.get("retention.events_days"))
    file_cutoff = now - timedelta(days=config.get("retention.files_days"))

    limit = (timefmt.to_db(event_cutoff),)

    with closing(open_database(config)) as conn:

        expired = _expired_files(config.log_dir, file_cutoff)

        files = [path for path in expired if _is_ingested(conn, path)]

        counts = {
            table: conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE timestamp < ?", limit
            ).fetchone()[0]
            for table in ("events", "observations")
        }

        if dry_run:

            return PruneResult(
                events=counts["events"],
                observations=counts["observations"],
                files=len(files),
                file_bytes=sum(path.stat().st_size for path in files),
                not_ingested=len(expired) - len(files),
            )

        with transaction(conn):

            for table in counts:
                conn.execute(f"DELETE FROM {table} WHERE timestamp < ?", limit)

            state.set_event_horizon(conn, event_cutoff)

        if any(counts.values()):

            # Deleting rows leaves free pages inside the file. VACUUM
            # needs the database to itself; if it can't have it, the
            # space is reused later, so that is not a failure.

            try:
                conn.execute("VACUUM")

            except sqlite3.OperationalError as error:
                logger.warning("Could not shrink the database: %s", error)

    removed = removed_bytes = 0

    gone: List[Tuple[str]] = []

    for path in files:

        size = path.stat().st_size

        try:
            path.unlink()

        except OSError as error:
            logger.warning("Could not delete %s: %s", path.name, error)
            continue

        removed += 1
        removed_bytes += size
        gone.append((path.name,))

    # With a file every few minutes, the list of those already ingested
    # would otherwise only ever grow.

    if gone:
        with closing(open_database(config)) as conn, transaction(conn):
            conn.executemany("DELETE FROM collected_files WHERE name = ?", gone)

    return PruneResult(
        events=counts["events"],
        observations=counts["observations"],
        files=removed,
        file_bytes=removed_bytes,
        not_ingested=len(expired) - len(files),
    )


def prune_daily(config, now: Optional[datetime] = None) -> Optional[PruneResult]:
    """:func:`prune`, unless it was done less than a day ago."""

    now = now or datetime.now(timezone.utc)

    with closing(open_database(config)) as conn:
        last = state.get_watermark(conn, *state.LAST_PRUNE)

    if last is not None and 0 <= now.timestamp() - last < 24 * 3600:
        return None

    result = prune(config, now=now)

    with closing(open_database(config)) as conn:
        state.set_watermark(conn, *state.LAST_PRUNE, int(now.timestamp()))

    return result
