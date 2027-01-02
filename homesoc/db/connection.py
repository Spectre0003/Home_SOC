"""
SQLite connection handling.

One place decides how Home SOC talks to its database, so every later
module gets the same guarantees without re-deriving them:

* **Owner-only file.** The database holds raw log lines, usernames and
  source addresses. It is created 0600 before SQLite ever touches it;
  SQLite gives the ``-wal`` and ``-shm`` side files the main file's mode.
* **WAL journal.** Readers (the dashboard, ``homesoc db stats``) do not
  block the writer, and the writer does not block them.
* **Foreign keys on.** SQLite leaves them off by default, per
  connection. Every connection opened here turns them on.
* **Explicit transactions.** The connection runs in autocommit mode and
  :func:`transaction` issues ``BEGIN IMMEDIATE`` itself. Python's
  implicit transaction handling is deliberately avoided -- it decides
  when to begin based on which statements it sees, and it makes DDL
  rollback (which SQLite supports, and which migrations rely on)
  behave differently across Python versions.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from homesoc.common.log import get_logger

logger = get_logger(__name__)


# STRICT tables arrived in SQLite 3.37; the schema uses them so a text
# value can never end up in an INTEGER column unnoticed. Ubuntu 22.04
# ships 3.37.2 and 24.04 ships 3.45, so this only rejects genuinely old
# systems -- with a clear message instead of a syntax error mid-migration.
MIN_SQLITE_VERSION = (3, 37, 0)


class DatabaseError(Exception):
    """Raised for a database that cannot be opened or used."""


class DatabaseNotFound(DatabaseError):
    """Raised when a database is required to exist but does not."""


def _check_sqlite_version() -> None:

    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:

        required = ".".join(str(part) for part in MIN_SQLITE_VERSION)

        raise DatabaseError(
            f"SQLite {sqlite3.sqlite_version} is too old; Home SOC needs "
            f"{required} or newer"
        )


def _create_private_file(path: Path) -> None:
    """
    Create an empty file readable only by its owner, if absent.

    ``O_EXCL`` makes this safe against a race with another process
    creating the same file; losing that race is fine, the file exists.
    A zero-byte file is a valid empty SQLite database.
    """

    try:
        descriptor = os.open(
            path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )

    except FileExistsError:
        return

    os.close(descriptor)


def connect(
    path: Path,
    *,
    busy_timeout_ms: int = 5000,
    create: bool = True,
    read_only: bool = False,
) -> sqlite3.Connection:
    """
    Open the database at *path* with Home SOC's standard settings.

    *create* False raises :class:`DatabaseNotFound` for a missing file
    instead of quietly making an empty one -- read-only commands should
    report "no database yet", not leave one behind.

    *read_only* opens the file in SQLite's ``mode=ro``: the OS handle is
    read-only, so the connection cannot write even if it tried, and the
    process needs no write permission on the database or its directory.
    That lets the web service run with the whole filesystem read-only to it
    (ADR 0011). It reads a live WAL database through the shared-memory file
    the writer maintains, so it still sees the newest committed data. It
    implies *create* False: a missing database is reported, never made.
    """

    _check_sqlite_version()

    path = Path(path)

    if read_only:
        create = False

    if not path.exists():

        if not create:
            raise DatabaseNotFound(f"No database at {path}")

        path.parent.mkdir(parents=True, exist_ok=True)

        _create_private_file(path)

    try:
        if read_only:
            # as_uri() encodes spaces and other characters in the path.
            conn = sqlite3.connect(
                f"{path.as_uri()}?mode=ro",
                uri=True,
                timeout=busy_timeout_ms / 1000,
                isolation_level=None,
            )

        else:
            conn = sqlite3.connect(
                path,
                timeout=busy_timeout_ms / 1000,
                isolation_level=None,
            )

    except sqlite3.Error as error:
        raise DatabaseError(f"Could not open {path}: {error}") from error

    conn.row_factory = sqlite3.Row

    try:
        # busy_timeout first: the pragmas below can themselves contend
        # for a lock when another process is mid-write.
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")

        if read_only:
            # mode=ro already forbids writes; this states the intent and
            # guards the connection if the open mode ever changes.
            conn.execute("PRAGMA query_only = ON")

        else:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")

    except sqlite3.DatabaseError as error:
        conn.close()
        raise DatabaseError(
            f"{path} is not a usable SQLite database: {error}"
        ) from error

    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """
    One atomic unit of work.

    ``BEGIN IMMEDIATE`` takes the write lock up front, so a second
    writer waits (up to ``busy_timeout``) at the start instead of
    failing halfway through with a deadlock-style error. Commits when
    the block exits normally, rolls back on any exception, including
    KeyboardInterrupt.
    """

    conn.execute("BEGIN IMMEDIATE")

    try:
        yield conn

    except BaseException:
        conn.execute("ROLLBACK")
        raise

    else:
        conn.execute("COMMIT")
