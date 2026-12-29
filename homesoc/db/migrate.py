"""
Schema migrations.

The schema is a numbered series of plain SQL files in
``homesoc/db/migrations/`` (``0001_events.sql``, ``0002_...sql``). The
database records which have been applied in ``schema_migrations``, with
a checksum of each file's content at the time. Three rules follow from
that record:

* **Applied migrations are immutable.** If an applied file's checksum no
  longer matches, the runner refuses to do anything. Editing history
  means the database in front of you and the schema the code believes in
  have silently diverged; the fix is a new migration, never an edit.
* **A database from the future is refused.** If the database records a
  migration this code does not contain, the code is older than the data
  (a checked-out old tag against a newer database). Running anyway would
  risk writing rows the newer schema considers invalid.
* **Each migration is atomic.** SQLite DDL is transactional, so a
  migration either lands completely, together with its
  ``schema_migrations`` row, or leaves the database exactly as it was.

Before applying anything to a database that already has history, the
runner takes an online backup (see :func:`backup_database`). The
transaction protects against a migration that *fails*; the backup
protects against one that *succeeds* and turns out to be wrong.

Constraints on migration SQL: plain statements only. ``PRAGMA
foreign_keys`` and ``VACUUM`` cannot run inside a transaction and must
not appear in a migration.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Dict, List, Optional

from homesoc.common.log import get_logger
from homesoc.db import timefmt
from homesoc.db.connection import DatabaseError, transaction

logger = get_logger(__name__)


MIGRATIONS_PACKAGE = "homesoc.db.migrations"

_FILENAME = re.compile(r"^(?P<version>\d{4})_(?P<name>[a-z0-9_]+)\.sql$")

_AUTO_BACKUP_PREFIX = "homesoc-pre-migrate-"

_BOOTSTRAP = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version      INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL,
    checksum     TEXT    NOT NULL,
    applied_at   TEXT    NOT NULL,
    duration_ms  INTEGER NOT NULL
) STRICT
"""

STATE_APPLIED = "applied"
STATE_PENDING = "pending"
STATE_MODIFIED = "MODIFIED"
STATE_MISSING = "MISSING"


class MigrationError(DatabaseError):
    """Raised when migrations cannot be loaded, verified or applied."""


# =============================================
# LOADING
# =============================================


@dataclass(frozen=True)
class Migration:
    """One migration file, as shipped with the code."""

    version: int
    name: str
    sql: str
    checksum: str


@dataclass(frozen=True)
class MigrationStatus:
    """One row of ``homesoc db status``."""

    version: int
    name: str
    state: str
    applied_at: Optional[str] = None


@dataclass(frozen=True)
class MigrationResult:
    """What one :func:`migrate` call did."""

    applied: List[Migration]
    backup: Optional[Path]


def checksum_of(sql: str) -> str:
    """
    SHA-256 of migration text with line endings normalised to LF.

    The repository is edited on Windows and moved through git, either
    of which can rewrite line endings. A checksum over raw bytes would
    then report an "edited" migration that nobody edited.
    """

    normalised = sql.replace("\r\n", "\n").replace("\r", "\n")

    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


def load_migrations(directory: Optional[Path] = None) -> List[Migration]:
    """
    Every migration, ordered by version.

    Reads the packaged ``homesoc.db.migrations`` unless *directory* is
    given (tests use that to build throwaway migration sets). Versions
    must be unique and contiguous from 1: a gap means a file went
    missing, and applying 0003 without 0002 would build on a schema that
    was never created.
    """

    if directory is None:
        entries = [
            (entry.name, entry.read_text(encoding="utf-8"))
            for entry in resources.files(MIGRATIONS_PACKAGE).iterdir()
            if entry.is_file()
        ]

    else:
        entries = [
            (path.name, path.read_text(encoding="utf-8"))
            for path in Path(directory).iterdir()
            if path.is_file()
        ]

    migrations: List[Migration] = []

    for filename, sql in entries:

        if not filename.endswith(".sql"):
            continue

        match = _FILENAME.match(filename)

        if match is None:
            raise MigrationError(
                f"Migration file {filename!r} does not match "
                "NNNN_lowercase_name.sql"
            )

        migrations.append(
            Migration(
                version=int(match.group("version")),
                name=match.group("name"),
                sql=sql,
                checksum=checksum_of(sql),
            )
        )

    migrations.sort(key=lambda migration: migration.version)

    for expected, migration in enumerate(migrations, start=1):

        if migration.version != expected:
            raise MigrationError(
                f"Migration versions must be contiguous from 0001; "
                f"expected {expected:04d} but found {migration.version:04d}"
                f" ({migration.name})"
            )

    return migrations


def split_statements(sql: str) -> List[str]:
    """
    Split a migration into individual statements.

    ``sqlite3.Connection.executescript`` would be simpler, but it
    issues its own COMMIT first, which would end the surrounding
    transaction and break atomicity. Splitting with
    ``sqlite3.complete_statement`` runs each statement inside the
    runner's transaction instead -- and, unlike splitting on ``;``, it
    understands that a trigger body contains semicolons.
    """

    statements: List[str] = []
    buffer = ""

    for line in sql.splitlines(keepends=True):

        buffer += line

        if sqlite3.complete_statement(buffer):
            statements.append(buffer.strip())
            buffer = ""

    leftover = "\n".join(
        line
        for line in buffer.splitlines()
        if line.strip() and not line.strip().startswith("--")
    )

    if leftover:
        raise MigrationError(
            "Migration ends with an incomplete statement (missing "
            f"semicolon?): {leftover[:80]!r}"
        )

    return statements


# =============================================
# STATE
# =============================================


def _ensure_bootstrap(conn: sqlite3.Connection) -> None:
    conn.execute(_BOOTSTRAP)


def _applied_rows(conn: sqlite3.Connection) -> Dict[int, sqlite3.Row]:

    _ensure_bootstrap(conn)

    return {
        row["version"]: row
        for row in conn.execute(
            "SELECT version, name, checksum, applied_at "
            "FROM schema_migrations ORDER BY version"
        )
    }


def status(
    conn: sqlite3.Connection,
    migrations: Optional[List[Migration]] = None,
) -> List[MigrationStatus]:
    """Applied / pending / modified / missing state of every migration."""

    if migrations is None:
        migrations = load_migrations()

    applied = _applied_rows(conn)

    known = {migration.version: migration for migration in migrations}

    rows: List[MigrationStatus] = []

    for migration in migrations:

        row = applied.get(migration.version)

        if row is None:
            state = STATE_PENDING

        elif row["checksum"] != migration.checksum:
            state = STATE_MODIFIED

        else:
            state = STATE_APPLIED

        rows.append(
            MigrationStatus(
                version=migration.version,
                name=migration.name,
                state=state,
                applied_at=row["applied_at"] if row else None,
            )
        )

    for version, row in applied.items():

        if version not in known:
            rows.append(
                MigrationStatus(
                    version=version,
                    name=row["name"],
                    state=STATE_MISSING,
                    applied_at=row["applied_at"],
                )
            )

    rows.sort(key=lambda entry: entry.version)

    return rows


def verify(
    conn: sqlite3.Connection,
    migrations: Optional[List[Migration]] = None,
) -> None:
    """Raise MigrationError unless the applied history matches the code."""

    problems = [
        entry
        for entry in status(conn, migrations)
        if entry.state in (STATE_MODIFIED, STATE_MISSING)
    ]

    if not problems:
        return

    lines = []

    for entry in problems:

        if entry.state == STATE_MODIFIED:
            lines.append(
                f"  {entry.version:04d}_{entry.name}: the file changed "
                "after it was applied (applied migrations are immutable; "
                "put the change in a new migration)"
            )

        else:
            lines.append(
                f"  {entry.version:04d}_{entry.name}: recorded in the "
                "database but absent from this code (the database is "
                "newer than the installed version)"
            )

    raise MigrationError(
        "Database and code disagree about the schema history:\n"
        + "\n".join(lines)
    )


def current_version(conn: sqlite3.Connection) -> int:
    """Highest applied migration version, or 0 for an empty database."""

    _ensure_bootstrap(conn)

    row = conn.execute(
        "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
    ).fetchone()

    return row["version"]


def require_current(
    conn: sqlite3.Connection,
    migrations: Optional[List[Migration]] = None,
) -> None:
    """Raise unless the schema is verified and fully up to date."""

    if migrations is None:
        migrations = load_migrations()

    verify(conn, migrations)

    pending = [
        entry for entry in status(conn, migrations)
        if entry.state == STATE_PENDING
    ]

    if pending:
        raise MigrationError(
            f"{len(pending)} pending migration(s); run 'homesoc db migrate'"
        )


# =============================================
# BACKUP
# =============================================


def backup_database(
    conn: sqlite3.Connection,
    backup_dir: Path,
    *,
    label: str = "manual",
    keep: Optional[int] = None,
) -> Path:
    """
    Write a consistent copy of the live database into *backup_dir*.

    Uses SQLite's online backup API, so it is correct while the WAL is
    active and while other connections are reading -- copying the
    ``.db`` file with ``cp`` is not, because committed data may still be
    sitting in the ``-wal`` file.

    The copy is written under a temporary name and renamed into place,
    so an interrupted backup never leaves a truncated file that looks
    like a good one. *keep*, when given, prunes older backups that share
    this call's label; backups with other labels are left alone.
    """

    backup_dir = Path(backup_dir)

    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    prefix = f"homesoc-{label}-"

    destination = backup_dir / f"{prefix}{stamp}.db"

    counter = 1

    while destination.exists():
        counter += 1
        destination = backup_dir / f"{prefix}{stamp}-{counter}.db"

    partial = destination.with_suffix(".db.partial")

    target = sqlite3.connect(partial)

    try:
        conn.backup(target)

    finally:
        target.close()

    partial.chmod(0o600)
    partial.replace(destination)

    logger.info("Database backed up to %s", destination)

    if keep is not None:
        _prune_backups(backup_dir, prefix, keep, newest=destination)

    return destination


def _prune_backups(
    backup_dir: Path, prefix: str, keep: int, newest: Path
) -> None:
    """
    Delete all but the *keep* most recent backups sharing *prefix*.

    *newest* -- the backup just written -- is never a candidate for
    deletion, whatever the file timestamps say. Ranking by mtime alone
    can tie for files written in quick succession, and a pruner that
    might delete the backup it was called to protect is worse than no
    pruner.
    """

    others = sorted(
        (
            path
            for path in backup_dir.glob(f"{prefix}*.db")
            if path != newest
        ),
        key=lambda path: path.stat().st_mtime_ns,
        reverse=True,
    )

    for stale in others[max(keep - 1, 0):]:

        try:
            stale.unlink()
            logger.debug("Pruned old backup %s", stale.name)

        except OSError as error:
            logger.warning("Could not remove old backup %s: %s", stale, error)


# =============================================
# MIGRATE
# =============================================


def migrate(
    conn: sqlite3.Connection,
    *,
    backup_dir: Optional[Path] = None,
    keep_backups: Optional[int] = None,
    migrations: Optional[List[Migration]] = None,
) -> MigrationResult:
    """
    Apply every pending migration, in order.

    Verifies the existing history first and refuses to proceed on a
    mismatch. Takes a backup before the first pending migration if (and
    only if) the database already has applied history -- a brand-new
    database has nothing to lose. Pass ``backup_dir=None`` to skip
    backups, which exists for tests, not for normal use.
    """

    if migrations is None:
        migrations = load_migrations()

    verify(conn, migrations)

    applied_versions = set(_applied_rows(conn))

    pending = [
        migration
        for migration in migrations
        if migration.version not in applied_versions
    ]

    if not pending:
        logger.debug("Database schema is current (v%d)", current_version(conn))
        return MigrationResult(applied=[], backup=None)

    backup: Optional[Path] = None

    if backup_dir is not None and applied_versions:

        backup = backup_database(
            conn,
            backup_dir,
            label="pre-migrate",
            keep=keep_backups,
        )

    done: List[Migration] = []

    for migration in pending:

        started = time.monotonic()

        try:
            with transaction(conn):

                # Another process may have applied this between our
                # check above and taking the write lock just now.

                already = conn.execute(
                    "SELECT 1 FROM schema_migrations WHERE version = ?",
                    (migration.version,),
                ).fetchone()

                if already:
                    continue

                for statement in split_statements(migration.sql):
                    conn.execute(statement)

                conn.execute(
                    "INSERT INTO schema_migrations "
                    "(version, name, checksum, applied_at, duration_ms) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        migration.version,
                        migration.name,
                        migration.checksum,
                        timefmt.utc_now_db(),
                        int((time.monotonic() - started) * 1000),
                    ),
                )

        except sqlite3.Error as error:
            raise MigrationError(
                f"Migration {migration.version:04d}_{migration.name} "
                f"failed and was rolled back: {error}"
            ) from error

        logger.info(
            "Applied migration %04d_%s", migration.version, migration.name
        )

        done.append(migration)

    return MigrationResult(applied=done, backup=backup)
