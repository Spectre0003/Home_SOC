"""Tests for incidents, response actions and reports (Stage 3, pass 3d)."""

from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing

from homesoc.db import incidents as incident_store
from homesoc.db import open_database
from homesoc.detect import correlate, rules
from homesoc.detect import linux as linux_detector
from homesoc.report import dashboard, incidents, summary
from homesoc.respond import actions
from test_alerts import at
from test_ingest import PipelineTestCase, accepted, failed


class ReportTestCase(PipelineTestCase):

    def attack(self, count=5, name="auth_2026-11-04_12-00-00.log"):

        self.write(name, at(10, count) + [accepted(50)])

        linux_detector.analyze(self.config)
        correlate.correlate(self.config)


class IncidentTests(ReportTestCase):

    def test_one_incident_per_alert_however_often_it_runs(self):

        self.attack()

        self.assertEqual(len(incidents.generate(self.config).created), 3)

        for _ in range(3):
            self.attack()
            self.assertEqual(incidents.generate(self.config), ([], 3))

    def test_incident_follows_its_alert_as_it_grows(self):

        self.attack(5)
        incidents.generate(self.config)

        self.attack(9, "auth_2026-11-04_13-00-00.log")
        self.assertEqual(incidents.generate(self.config).created, [])

        with closing(open_database(self.config)) as conn:
            rows = incident_store.recent(conn, 10)

        self.assertEqual({row["event_count"] for row in rows}, {9})


class ResponseTests(ReportTestCase):

    def test_only_qualifying_incidents_and_only_once(self):

        self.attack()
        incidents.generate(self.config)

        first = actions.respond(self.config)

        self.assertEqual((len(first.actions), first.not_qualifying), (1, 2))
        self.assertEqual(actions.respond(self.config).actions, [])

    def test_no_action_without_a_source_address(self):

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(n, ip="somehost") for n in range(3)] + [accepted(9, ip="somehost")],
        )
        correlate.correlate(self.config)
        incidents.generate(self.config)

        result = actions.respond(self.config)

        self.assertEqual((result.actions, result.no_target), ([], 1))

    def test_database_refuses_an_enforced_action(self):

        self.attack()
        incidents.generate(self.config)

        with closing(open_database(self.config)) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO response_actions (incident_id, action_type, "
                    "target, status, created_at) VALUES (1, 'block_ip', 'x', "
                    "'enforced', '2026-11-04T10:00:00.000000Z')"
                )


class ReportTests(ReportTestCase):

    def test_summary_and_dashboard_agree(self):

        self.attack()
        incidents.generate(self.config)
        actions.respond(self.config)

        totals = summary.summarize(self.config)
        page = dashboard.generate(self.config)

        self.assertEqual(totals.total, page.total_alerts)
        self.assertEqual(page[:4], (3, 3, 3, 1))
        self.assertEqual(totals.by_ip, [("198.51.100.7", 2)])

    def test_dashboard_escapes_log_content(self):

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(n, user="<script>") for n in range(3)]
            + [accepted(9, user="<script>")],
        )
        correlate.correlate(self.config)
        incidents.generate(self.config)
        dashboard.generate(self.config)

        html = self.config.dashboard_file.read_text(encoding="utf-8")

        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_empty_database(self):

        self.assertEqual(summary.summarize(self.config).total, 0)
        self.assertEqual(incidents.generate(self.config), ([], 0))
        self.assertEqual(actions.respond(self.config), ([], 0, 0))
        self.assertEqual(dashboard.generate(self.config)[:4], (0, 0, 0, 0))

    def test_unknown_rule_still_has_a_reason(self):

        self.assertEqual(rules.reason_for("retired-rule"), "retired-rule")


if __name__ == "__main__":
    unittest.main()
