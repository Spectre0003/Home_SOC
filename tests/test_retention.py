"""Tests for retention, and Stage 3's acceptance test (pass 3e)."""

from __future__ import annotations

import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone

from homesoc import retention
from homesoc.db import alerts as alert_store
from homesoc.db import incidents as incident_store
from homesoc.db import open_database
from homesoc.detect import correlate
from homesoc.detect import linux as linux_detector
from homesoc.detect import windows as windows_detector
from homesoc.report import incidents
from homesoc.respond import actions
from test_alerts import at
from test_ingest import SUDO, PipelineTestCase, accepted, win


NAME = "auth_2026-11-04_12-00-00.log"

# Fixture events are from 4 November 2026.
SOON = datetime(2026, 11, 10, tzinfo=timezone.utc)
MONTH = datetime(2026, 12, 10, tzinfo=timezone.utc)
LATER = datetime(2027, 3, 1, tzinfo=timezone.utc)


class RetentionTests(PipelineTestCase):

    def setUp(self):

        super().setUp()

        self.lines = at(10, 5) + [accepted(50), SUDO]
        self.write(NAME, self.lines)

    def run_all(self):

        linux_detector.analyze(self.config)
        windows_detector.analyze(self.config)
        correlate.correlate(self.config)
        incidents.generate(self.config)
        actions.respond(self.config)

    def totals(self):

        with closing(open_database(self.config)) as conn:
            return (
                alert_store.count(conn),
                sum(incident_store.count_by_status(conn).values()),
                incident_store.count_actions(conn),
            )

    def test_ten_runs_equal_one(self):

        self.write(
            "windows_2026-11-04_12-00-00.log", [win(n, minute=n) for n in range(5)]
        )

        self.run_all()
        once = self.totals()

        for hour in range(13, 22):
            self.write(f"auth_2026-11-04_{hour}-00-00.log", self.lines)
            self.run_all()

        self.assertEqual(self.totals(), once)
        self.assertEqual(once[0], 5)

    def test_nothing_expires_early(self):

        self.run_all()

        self.assertEqual(
            retention.prune(self.config, now=SOON), (0, 0, 0, 0, 0)
        )

    def test_files_expire_before_events(self):

        self.run_all()

        result = retention.prune(self.config, now=MONTH)

        self.assertEqual((result.events, result.files), (0, 1))
        self.assertFalse((self.config.log_dir / NAME).exists())
        self.assertEqual(len(self.events()), 6)

    def test_alerts_and_incidents_outlive_their_events(self):

        self.run_all()
        before = self.totals()

        result = retention.prune(self.config, now=LATER)

        self.assertEqual((result.events, result.observations), (6, 1))
        self.assertEqual(self.events(), [])
        self.assertEqual(self.totals(), before)

    def test_pruned_events_do_not_come_back(self):

        self.run_all()
        before = self.totals()

        retention.prune(self.config, now=LATER)

        # auth.log still has the old lines and is copied again.
        self.write("auth_2027-03-01_12-00-00.log", self.lines)
        self.run_all()

        self.assertEqual(self.events(), [])
        self.assertEqual(self.totals(), before)

    def test_dry_run_deletes_nothing(self):

        self.run_all()

        preview = retention.prune(self.config, dry_run=True, now=LATER)

        self.assertEqual(len(self.events()), 6)
        self.assertTrue((self.config.log_dir / NAME).exists())
        self.assertEqual(retention.prune(self.config, now=LATER), preview)

    def test_file_not_ingested_is_kept(self):

        result = retention.prune(self.config, now=LATER)

        self.assertEqual((result.files, result.not_ingested), (0, 1))
        self.assertTrue((self.config.log_dir / NAME).exists())

    def test_only_collected_files_are_deleted(self):

        keep = ["alerts.log", "homesoc.log", "windows_security_2026-09-01.log"]

        for name in keep + ["journal_2026-11-04_12-00-00.log"]:
            self.write(name, ["x"])

        self.ingest()
        retention.prune(self.config, now=LATER)

        left = {path.name for path in self.config.log_dir.iterdir()}

        self.assertEqual(left, set(keep))

    def test_horizon_never_moves_back(self):

        self.ingest()
        retention.prune(self.config, now=LATER)
        retention.prune(self.config, now=LATER - timedelta(days=200))

        self.write("auth_2027-03-01_12-00-00.log", self.lines)
        self.ingest()

        self.assertEqual(self.events(), [])


if __name__ == "__main__":
    unittest.main()
