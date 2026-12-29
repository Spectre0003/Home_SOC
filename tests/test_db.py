"""
Tests for the database foundation (Stage 3, pass 3a).

Standard-library ``unittest`` so they run with no extra tooling:

    python -m unittest discover -s tests -v

(pytest collects them unchanged. The full test suite and CI arrive in
Stage 5; these exist now because a migration runner that corrupts a
database is the worst place for a bug to hide.)
"""

from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from homesoc.db import migrate, stats, timefmt
from homesoc.db.connection import (
    DatabaseNotFound,
    connect,
    transaction,
)


def write_migrations(directory: Path, files: dict) -> Path:

    directory.mkdir(parents=True, exist_ok=True)

    for name, sql in files.items():
        (directory / name).write_text(sql, encoding="utf-8")

    return directory


class TempDirTestCase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def open(self, name="test.db"):
        conn = connect(self.tmp / name)
        self.addCleanup(conn.close)
        return conn


# =============================================
# TIMESTAMP FORMAT
# =============================================


class TimefmtTests(unittest.TestCase):

    def test_fixed_width_even_for_whole_seconds(self):

        whole = datetime(2026, 11, 4, 15, 0, 0, tzinfo=timezone.utc)
        frac = whole + timedelta(microseconds=5)

        self.assertEqual(timefmt.to_db(whole), "2026-11-04T15:00:00.000000Z")
        self.assertEqual(timefmt.to_db(frac), "2026-11-04T15:00:00.000005Z")
        self.assertEqual(len(timefmt.to_db(whole)), timefmt.TIMESTAMP_LENGTH)

    def test_text_order_is_time_order(self):

        base = datetime(2026, 1, 1, tzinfo=timezone.utc)

        moments = [base + timedelta(seconds=s) for s in (0, 0.5, 1, 59, 3600)]

        strings = [timefmt.to_db(moment) for moment in moments]

        self.assertEqual(strings, sorted(strings))

    def test_converts_other_zones_to_utc(self):

        ist = timezone(timedelta(hours=5, minutes=30))

        local = datetime(2026, 11, 4, 20, 30, 0, tzinfo=ist)

        self.assertEqual(timefmt.to_db(local), "2026-11-04T15:00:00.000000Z")

    def test_round_trip(self):

        original = datetime(2026, 11, 4, 15, 1, 2, 345678, tzinfo=timezone.utc)

        self.assertEqual(timefmt.from_db(timefmt.to_db(original)), original)

    def test_naive_datetime_rejected(self):

        with self.assertRaises(ValueError):
            timefmt.to_db(datetime(2026, 11, 4, 15, 0, 0))


# =============================================
# CONNECTION
# =============================================


class ConnectionTests(TempDirTestCase):

    def test_pragmas(self):

        conn = self.open()

        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_file_is_owner_only(self):

        self.open()

        mode = stat.S_IMODE((self.tmp / "test.db").stat().st_mode)

        self.assertEqual(mode, 0o600)

    def test_missing_database_without_create(self):

        with self.assertRaises(DatabaseNotFound):
            connect(self.tmp / "absent.db", create=False)

        self.assertFalse((self.tmp / "absent.db").exists())

    def test_transaction_commits(self):

        conn = self.open()
        conn.execute("CREATE TABLE t (x INTEGER)")

        with transaction(conn):
            conn.execute("INSERT INTO t VALUES (1)")

        self.assertEqual(conn.execute("SELECT COUNT(*) FROM t").fetchone()[0], 1)

    def test_transaction_rolls_back_on_error(self):

        conn = self.open()
        conn.execute("CREATE TABLE t (x INTEGER)")

        with self.assertRaises(RuntimeError):
            with transaction(conn):
                conn.execute("INSERT INTO t VALUES (1)")
                raise RuntimeError("boom")

        self.assertEqual(conn.execute("SELECT COUNT(*) FROM t").fetchone()[0], 0)


# =============================================
# STATEMENT SPLITTING
# =============================================


class SplitStatementsTests(unittest.TestCase):

    def test_splits_and_keeps_comments_out_of_the_way(self):

        sql = "-- header\nCREATE TABLE a (x INTEGER);\n\n-- more\nCREATE TABLE b (y INTEGER);\n-- trailing\n"

        statements = migrate.split_statements(sql)

        self.assertEqual(len(statements), 2)
        self.assertIn("CREATE TABLE a", statements[0])
        self.assertIn("CREATE TABLE b", statements[1])

    def test_trigger_body_semicolons_do_not_split(self):

        sql = (
            "CREATE TABLE a (x INTEGER);\n"
            "CREATE TRIGGER trg AFTER INSERT ON a BEGIN\n"
            "  INSERT INTO a VALUES (1);\n"
            "  INSERT INTO a VALUES (2);\n"
            "END;\n"
        )

        self.assertEqual(len(migrate.split_statements(sql)), 2)

    def test_incomplete_final_statement_is_an_error(self):

        with self.assertRaises(migrate.MigrationError):
            migrate.split_statements("CREATE TABLE a (x INTEGER)")


# =============================================
# LOADING
# =============================================


class LoadMigrationsTests(TempDirTestCase):

    def test_packaged_migrations_load(self):

        migrations = migrate.load_migrations()

        self.assertGreaterEqual(len(migrations), 1)
        self.assertEqual(migrations[0].version, 1)
        self.assertEqual(migrations[0].name, "events")

    def test_gap_in_versions_rejected(self):

        directory = write_migrations(
            self.tmp / "m",
            {
                "0001_a.sql": "CREATE TABLE a (x INTEGER);",
                "0003_c.sql": "CREATE TABLE c (x INTEGER);",
            },
        )

        with self.assertRaisesRegex(migrate.MigrationError, "contiguous"):
            migrate.load_migrations(directory)

    def test_badly_named_file_rejected(self):

        directory = write_migrations(
            self.tmp / "m", {"events.sql": "SELECT 1;"}
        )

        with self.assertRaisesRegex(migrate.MigrationError, "does not match"):
            migrate.load_migrations(directory)

    def test_checksum_ignores_line_endings(self):

        self.assertEqual(
            migrate.checksum_of("a\nb\n"), migrate.checksum_of("a\r\nb\r\n")
        )


# =============================================
# MIGRATE
# =============================================


TWO_MIGRATIONS = {
    "0001_first.sql": "CREATE TABLE first (x INTEGER) STRICT;",
    "0002_second.sql": "CREATE TABLE second (y INTEGER) STRICT;",
}


class MigrateTests(TempDirTestCase):

    def test_fresh_database_gets_everything_and_no_backup(self):

        conn = self.open()

        result = migrate.migrate(conn, backup_dir=self.tmp / "backups")

        self.assertEqual(
            [m.version for m in result.applied],
            [m.version for m in migrate.load_migrations()],
        )
        self.assertIsNone(result.backup)
        self.assertFalse((self.tmp / "backups").exists())

    def test_rerun_is_a_no_op(self):

        conn = self.open()

        migrate.migrate(conn, backup_dir=self.tmp / "backups")

        again = migrate.migrate(conn, backup_dir=self.tmp / "backups")

        self.assertEqual(again.applied, [])
        self.assertIsNone(again.backup)

    def test_events_table_enforces_its_constraints(self):

        conn = self.open()
        migrate.migrate(conn)

        insert = (
            "INSERT INTO events (event_id, timestamp, platform, category, "
            "action, outcome, raw, ingested_at) "
            "VALUES (?, ?, 'linux', 'authentication', 'ssh_login', "
            "'failure', 'raw', ?)"
        )

        good = "2026-11-04T15:00:00.000000Z"

        conn.execute(insert, ("abc", good, good))

        with self.assertRaises(sqlite3.IntegrityError):   # duplicate event_id
            conn.execute(insert, ("abc", good, good))

        with self.assertRaises(sqlite3.IntegrityError):   # wrong shape
            conn.execute(insert, ("def", "2026-11-04T15:00:00+00:00", good))

        with self.assertRaises(sqlite3.IntegrityError):   # STRICT: text in INTEGER
            conn.execute(
                "INSERT INTO events (event_id, timestamp, platform, category, "
                "action, outcome, raw, ingested_at, logon_type) "
                "VALUES ('ghi', ?, 'windows', 'a', 'b', 'c', 'r', ?, 'abc')",
                (good, good),
            )

    def test_modified_applied_migration_is_refused(self):

        directory = write_migrations(self.tmp / "m", TWO_MIGRATIONS)

        conn = self.open()

        migrate.migrate(conn, migrations=migrate.load_migrations(directory))

        (directory / "0001_first.sql").write_text(
            "CREATE TABLE first (x INTEGER, tampered INTEGER) STRICT;",
            encoding="utf-8",
        )

        with self.assertRaisesRegex(migrate.MigrationError, "immutable"):
            migrate.migrate(conn, migrations=migrate.load_migrations(directory))

        states = {
            entry.version: entry.state
            for entry in migrate.status(conn, migrate.load_migrations(directory))
        }

        self.assertEqual(states[1], migrate.STATE_MODIFIED)
        self.assertEqual(states[2], migrate.STATE_APPLIED)

    def test_database_newer_than_code_is_refused(self):

        directory = write_migrations(self.tmp / "m", TWO_MIGRATIONS)

        conn = self.open()

        migrate.migrate(conn, migrations=migrate.load_migrations(directory))

        (directory / "0002_second.sql").unlink()

        with self.assertRaisesRegex(migrate.MigrationError, "newer"):
            migrate.migrate(conn, migrations=migrate.load_migrations(directory))

    def test_failed_migration_rolls_back_completely(self):

        directory = write_migrations(
            self.tmp / "m",
            {
                "0001_ok.sql": "CREATE TABLE ok (x INTEGER) STRICT;",
                "0002_bad.sql": (
                    "CREATE TABLE half (x INTEGER) STRICT;\n"
                    "INSERT INTO nonexistent VALUES (1);\n"
                ),
            },
        )

        conn = self.open()

        with self.assertRaisesRegex(migrate.MigrationError, "rolled back"):
            migrate.migrate(
                conn,
                backup_dir=self.tmp / "backups",
                migrations=migrate.load_migrations(directory),
            )

        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }

        self.assertIn("ok", tables)           # 0001 committed on its own
        self.assertNotIn("half", tables)      # 0002's CREATE rolled back
        self.assertEqual(migrate.current_version(conn), 1)

    def test_backup_taken_before_upgrading_existing_database(self):

        directory = write_migrations(self.tmp / "m", TWO_MIGRATIONS)
        migrations = migrate.load_migrations(directory)

        conn = self.open()

        migrate.migrate(conn, migrations=migrations[:1])

        conn.execute("INSERT INTO first VALUES (42)")

        result = migrate.migrate(
            conn, backup_dir=self.tmp / "backups", migrations=migrations
        )

        self.assertEqual([m.version for m in result.applied], [2])
        self.assertIsNotNone(result.backup)
        self.assertTrue(result.backup.exists())

        snapshot = sqlite3.connect(result.backup)
        self.addCleanup(snapshot.close)

        # The backup is the pre-upgrade state: has the data, lacks table two.
        self.assertEqual(snapshot.execute("SELECT x FROM first").fetchone()[0], 42)

        with self.assertRaises(sqlite3.OperationalError):
            snapshot.execute("SELECT * FROM second")

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_backup_permissions(self):

        conn = self.open()
        migrate.migrate(conn)

        path = migrate.backup_database(conn, self.tmp / "backups")

        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE((self.tmp / "backups").stat().st_mode), 0o700
        )

    def test_old_automatic_backups_pruned_but_manual_ones_kept(self):

        conn = self.open()
        migrate.migrate(conn)

        backups = self.tmp / "backups"

        manual = migrate.backup_database(conn, backups, label="manual")

        # Four automatic backups with distinct, known ages (oldest first).
        aged = []

        for index in range(4):

            path = migrate.backup_database(conn, backups, label="pre-migrate")

            stamp = datetime.now().timestamp() - 1000 + index
            os.utime(path, (stamp, stamp))

            aged.append(path)

        newest = migrate.backup_database(
            conn, backups, label="pre-migrate", keep=2
        )

        survivors = set(backups.glob("homesoc-pre-migrate-*.db"))

        # keep=2 -> the one just written plus the most recent older one.
        self.assertEqual(survivors, {newest, aged[-1]})
        self.assertTrue(manual.exists())

    def test_prune_never_deletes_the_backup_just_written(self):

        conn = self.open()
        migrate.migrate(conn)

        backups = self.tmp / "backups"

        # keep=1 and an "older" file with a *newer* mtime than the one
        # about to be written: ranking by mtime alone would drop the new
        # backup.
        decoy = migrate.backup_database(conn, backups, label="pre-migrate")

        future = datetime.now().timestamp() + 10_000
        os.utime(decoy, (future, future))

        newest = migrate.backup_database(
            conn, backups, label="pre-migrate", keep=1
        )

        self.assertTrue(newest.exists())
        self.assertFalse(decoy.exists())

    def test_two_backups_in_one_second_do_not_collide(self):

        conn = self.open()
        migrate.migrate(conn)

        first = migrate.backup_database(conn, self.tmp / "backups")
        second = migrate.backup_database(conn, self.tmp / "backups")

        self.assertNotEqual(first, second)
        self.assertTrue(first.exists() and second.exists())

    def test_require_current(self):

        conn = self.open()

        with self.assertRaisesRegex(migrate.MigrationError, "pending"):
            migrate.require_current(conn)

        migrate.migrate(conn)

        migrate.require_current(conn)   # no longer raises


# =============================================
# STATS
# =============================================


class StatsTests(TempDirTestCase):

    def test_stats_report_rows_and_span(self):

        path = self.tmp / "s.db"

        conn = connect(path)
        self.addCleanup(conn.close)

        migrate.migrate(conn)

        stamps = ["2026-11-01T00:00:00.000000Z", "2026-11-03T12:00:00.000000Z"]

        for index, stamp in enumerate(stamps):
            conn.execute(
                "INSERT INTO events (event_id, timestamp, platform, category, "
                "action, outcome, raw, ingested_at) "
                "VALUES (?, ?, 'linux', 'authentication', 'ssh_login', "
                "'failure', 'raw', ?)",
                (f"id{index}", stamp, stamp),
            )

        info = stats.collect(conn, path)

        self.assertEqual(info.tables["events"], 2)
        self.assertEqual(info.events_first, stamps[0])
        self.assertEqual(info.events_last, stamps[1])
        self.assertEqual(info.schema_version, len(migrate.load_migrations()))
        self.assertEqual(info.journal_mode, "wal")


if __name__ == "__main__":
    unittest.main()
