"""
Read-only database introspection, for ``homesoc db stats``.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

from homesoc.db import migrate


@dataclass(frozen=True)
class DatabaseStats:
    """A snapshot of the database's size and contents."""

    path: Path
    size_bytes: int
    wal_bytes: int
    sqlite_version: str
    journal_mode: str
    schema_version: int
    tables: Dict[str, int] = field(default_factory=dict)
    events_first: Optional[str] = None
    events_last: Optional[str] = None


def _quote(identifier: str) -> str:
    """Quote an identifier taken from sqlite_master."""

    return '"' + identifier.replace('"', '""') + '"'


def _size(path: Path) -> int:

    try:
        return path.stat().st_size

    except OSError:
        return 0


def collect(conn: sqlite3.Connection, path: Path) -> DatabaseStats:
    """Gather a :class:`DatabaseStats` for the open database at *path*."""

    path = Path(path)

    names = [
        row["name"]
        for row in conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        )
    ]

    tables = {
        name: conn.execute(
            f"SELECT COUNT(*) AS n FROM {_quote(name)}"
        ).fetchone()["n"]
        for name in names
    }

    first = last = None

    if tables.get("events"):

        bounds = conn.execute(
            "SELECT MIN(timestamp) AS first, MAX(timestamp) AS last "
            "FROM events"
        ).fetchone()

        first, last = bounds["first"], bounds["last"]

    return DatabaseStats(
        path=path,
        size_bytes=_size(path),
        wal_bytes=_size(path.with_name(path.name + "-wal")),
        sqlite_version=sqlite3.sqlite_version,
        journal_mode=conn.execute("PRAGMA journal_mode").fetchone()[0],
        schema_version=migrate.current_version(conn),
        tables=tables,
        events_first=first,
        events_last=last,
    )
