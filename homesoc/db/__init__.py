"""
The Home SOC datastore (Stage 3, ADR 0004).

SQLite replaces the flat files -- ``alerts.log``, ``incidents.log``,
the ``*_state.txt`` suppression files and the watermark JSON -- as the
system of record. Modules:

    connection   connect(), transaction(); WAL, foreign keys, 0600 file
    migrate      numbered SQL migrations, checksums, backups
    timefmt      the one canonical timestamp string format
    stats        read-only introspection for ``homesoc db stats``

Most callers want :func:`open_database`.
"""

from __future__ import annotations

import sqlite3

from homesoc.common.log import get_logger
from homesoc.db import migrate
from homesoc.db.connection import (
    DatabaseError,
    DatabaseNotFound,
    connect,
    transaction,
)

__all__ = [
    "DatabaseError",
    "DatabaseNotFound",
    "connect",
    "open_database",
    "transaction",
]

logger = get_logger(__name__)


def open_database(config, *, auto_migrate: bool = True) -> sqlite3.Connection:
    """
    Open the configured database, ready to use.

    With *auto_migrate* (the default) pending migrations are applied --
    after an automatic backup, if the database already has history -- so
    upgrading the code never leaves the pipeline failing on a missing
    table because ``homesoc db migrate`` was forgotten. With it off, a
    database that is not fully current raises
    :class:`homesoc.db.migrate.MigrationError` instead; read-only tools
    use that so they never alter a database they were only asked to
    look at.
    """

    config.ensure_directories()

    conn = connect(
        config.database_path,
        busy_timeout_ms=config.get("database.busy_timeout_ms"),
    )

    try:
        if auto_migrate:

            migrate.migrate(
                conn,
                backup_dir=config.backup_dir,
                keep_backups=config.get("database.backup_keep"),
            )

        else:
            migrate.require_current(conn)

    except BaseException:
        conn.close()
        raise

    return conn
