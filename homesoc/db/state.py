"""
Small persistent values: collector watermarks and the retention horizon.

A watermark is the highest record ID collected so far from one source.
v1.2 kept it in ``windows_watermark.json``; that file is now read once,
to carry an existing position over, and never written again.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from homesoc.common.log import get_logger
from homesoc.db import timefmt

logger = get_logger(__name__)


COLLECTOR_WINDOWS = "windows"


def get_watermark(
    conn: sqlite3.Connection, collector: str, source: str
) -> Optional[int]:
    """The stored watermark, or None if this source was never collected."""

    row = conn.execute(
        "SELECT watermark FROM collector_state "
        "WHERE collector = ? AND source = ?",
        (collector, source),
    ).fetchone()

    return row["watermark"] if row else None


def set_watermark(
    conn: sqlite3.Connection, collector: str, source: str, watermark: int
) -> None:
    """
    Store the watermark, replacing any previous one.

    It may legitimately move backwards: a cleared Security log restarts
    its record IDs, and the collector then resumes from the new ones.
    """

    conn.execute(
        "INSERT INTO collector_state (collector, source, watermark, updated_at) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT (collector, source) DO UPDATE SET "
        "watermark = excluded.watermark, updated_at = excluded.updated_at",
        (collector, source, int(watermark), timefmt.utc_now_db()),
    )


def import_legacy_watermark(
    conn: sqlite3.Connection, path: Path, collector: str, source: str
) -> Optional[int]:
    """
    Seed the watermark from the v1.2 JSON file, if the database has none.

    Returns the watermark now in effect. An unreadable or malformed file
    means bootstrapping, which is safe: overlapping events are ignored
    on ingest.
    """

    current = get_watermark(conn, collector, source)

    if current is not None:
        return current

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))

    except FileNotFoundError:
        return None

    except (OSError, ValueError) as error:
        logger.warning("Could not read %s, ignoring it: %s", path, error)
        return None

    value = data.get(source) if isinstance(data, dict) else None

    if not isinstance(value, int) or isinstance(value, bool):
        return None

    set_watermark(conn, collector, source, value)

    logger.info(
        "Imported the %s watermark for %s from %s: %d",
        collector,
        source,
        Path(path).name,
        value,
    )

    return value


# =============================================
# RETENTION
# =============================================
#
# Kept in the same table as a whole number of seconds. Rounded down, so
# the horizon is never later than the cutoff actually used.
# =============================================

_RETENTION = ("retention", "events")

# When old data was last deleted automatically.
LAST_PRUNE = ("retention", "last_run")


def set_event_horizon(conn: sqlite3.Connection, cutoff: datetime) -> None:
    """Remember that events before *cutoff* have been pruned."""

    current = get_watermark(conn, *_RETENTION)

    seconds = int(cutoff.timestamp())

    # Raising the retention period does not bring pruned events back.

    if current is None or seconds > current:
        set_watermark(conn, *_RETENTION, seconds)


def get_event_horizon(conn: sqlite3.Connection) -> Optional[datetime]:
    """The time before which events are not stored, if ever pruned."""

    seconds = get_watermark(conn, *_RETENTION)

    if seconds is None:
        return None

    return datetime.fromtimestamp(seconds, timezone.utc)
