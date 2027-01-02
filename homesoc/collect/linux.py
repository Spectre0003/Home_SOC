"""
Linux log collection.

Each run reads what was added to the authentication log since the last
one, and keeps it in a file of its own. The position is stored in the
database, so it survives a reboot, and a log that logrotate has replaced
is first read to its end.

Up to v1.7 the whole log was copied every time. That is harmless a few
times a day, and fills the disk every five minutes.
"""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import List, Optional

from homesoc.collect import CollectionError, files
from homesoc.common.log import get_logger
from homesoc.db import open_database, timefmt

logger = get_logger(__name__)


def _get_position(conn: sqlite3.Connection, log: Path) -> Optional[files.Position]:

    row = conn.execute(
        "SELECT read_to, head FROM log_positions WHERE path = ?", (str(log),)
    ).fetchone()

    return files.Position(*row) if row else None


def _set_position(
    conn: sqlite3.Connection, log: Path, position: files.Position
) -> None:

    conn.execute(
        "INSERT INTO log_positions (path, read_to, head, updated_at) "
        "VALUES (?, ?, ?, ?) ON CONFLICT (path) DO UPDATE SET "
        "read_to = excluded.read_to, head = excluded.head, "
        "updated_at = excluded.updated_at",
        (str(log), *position, timefmt.utc_now_db()),
    )


def collect_auth_log(config) -> Optional[Path]:
    """
    Keep what is new in the authentication log.

    Returns the file it is in, or None if nothing was new. Raises
    :class:`CollectionError` if the log could not be read.
    """

    log = config.linux_auth_log

    with closing(open_database(config)) as conn:

        try:
            new = files.read_new(log, _get_position(conn, log))

        except FileNotFoundError as error:
            raise CollectionError(
                f"{log} not found; set collection.linux.auth_log in config.yaml "
                "(a system that only uses journald has no auth.log)"
            ) from error

        except PermissionError as error:
            raise CollectionError(
                f"Permission denied reading {error.filename or log}; "
                "add your user to the 'adm' group"
            ) from error

        except OSError as error:
            raise CollectionError(f"Could not read {log}: {error}") from error

        if new.gap:
            logger.warning(
                "%s was replaced, and the part after the last collection was "
                "not found; some lines may be missing",
                log,
            )

        path = files.store(config, "auth", new.data) if new.data else None

        # Only once the lines are safely on disk. If this fails, they are
        # read again, and storing them twice changes nothing.

        _set_position(conn, log, new.position)

    return path


def check_not_silent(config) -> None:
    """
    Raise :class:`CollectionError` if nothing is written to the log.

    Reading a file that no longer grows works every time. Cron alone
    logs a session every hour on a normal server, so a day without a
    line means that logging itself stopped.
    """

    limit = config.get("collection.linux.max_quiet_hours")

    if limit is None:
        return

    hours = (time.time() - config.linux_auth_log.stat().st_mtime) / 3600

    if hours > limit:
        raise CollectionError(
            f"Nothing was written to {config.linux_auth_log} for {hours:.0f} "
            "hours; is rsyslog running?"
        )


def collect(config) -> List[Path]:
    """
    Run Linux collection. Returns the files written: one, or none if
    nothing was new.

    Raises :class:`CollectionError` if the authentication log could not
    be read, or has stopped growing.
    """

    path = collect_auth_log(config)

    check_not_silent(config)

    if path is None:
        logger.info("No new Linux log lines since the last collection")
        return []

    logger.info(
        "Collected new Linux log lines: %s (%s bytes)",
        path.name,
        f"{path.stat().st_size:,}",
    )

    return [path]
