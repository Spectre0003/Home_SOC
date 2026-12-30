"""Tests for incidents, response actions and reports (Stage 3, pass 3d)."""

from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing

from test_alerts import at
from test_ingest import PipelineTestCase, accepted, failed, win

from homesoc.db import incidents as incident_store
from homesoc.db import migrate, open_database
from homesoc.db.connection import connect
from homesoc.report import dashboard, incidents, summary
from homesoc.respond import actions


class ReportTestCase(PipelineTestCase):

    def attack(self, count=5, name="auth_2026-11-04_12-00-00.log"):

        self.write(name, at(10, count) + [accepted(50)])

        self.detect("linux")
        self.detect("any")


class IncidentTests(ReportTestCase):

    def test_one_incident_per_attack_however_often_it_runs(self):

        self.attack()

        self.assertEqual(incidents.generate(self.config), (["INC-00001"], [], 1))

        for _ in range(3):
            self.attack()
            self.assertEqual(incidents.generate(self.config), ([], [], 1))

    def test_incident_follows_its_alert_as_it_grows(self):

        self.attack(5)
        incidents.generate(self.config)

        self.attack(9, "auth_2026-11-04_13-00-00.log")
        self.assertEqual(incidents.generate(self.config).created, [])

        with closing(open_database(self.config)) as conn:
            rows = incident_store.listed(conn, 10)

        self.assertEqual({row["event_count"] for row in rows}, {9})


class GroupingTests(ReportTestCase):

    def grouped(self, *lines, windows=()):
        """Run detection and grouping; rule IDs of each incident, by number."""

        if lines:
            self.count = getattr(self, "count", 10) + 1
            self.write(f"auth_2026-11-06_{self.count}-00-00.log", lines)

        if windows:
            self.write("windows_2026-11-06_12-00-00.log", windows)

        self.detect()
        incidents.generate(self.config)

        with closing(open_database(self.config)) as conn:

            found = {}

            for number, rule in conn.execute(
                "SELECT ia.incident_id, a.rule_id FROM incident_alerts ia "
                "JOIN alerts a ON a.id = ia.alert_id ORDER BY a.rule_id"
            ):
                found.setdefault(number, []).append(rule)

        return found

    def test_a_spray_is_one_incident(self):

        lines = [failed(n, user=f"u{n}") for n in range(6)]

        self.assertEqual(
            self.grouped(*lines),
            {1: ["linux-brute-force-source", "linux-failed-logins", "linux-password-spray"]},
        )

    def test_two_attackers_at_once_are_two_incidents(self):

        lines = [
            failed(n, ip=f"198.51.100.{n % 3 // 2 + 1}") for n in range(24)
        ]

        found = self.grouped(*lines)

        # The alert about the whole host goes with the busier attacker.

        self.assertEqual(
            found,
            {
                1: ["linux-brute-force-source", "linux-failed-logins"],
                2: ["linux-brute-force-source"],
            },
        )

    def test_same_source_hours_later_is_another_incident(self):

        self.assertEqual(len(self.grouped(*at(10, 5), *at(14, 5))), 2)

    def test_later_alert_joins_the_incident(self):

        self.assertEqual(len(self.grouped(*at(10, 5))[1]), 2)

        found = self.grouped(*at(10, 5), accepted(50))

        self.assertEqual(list(found), [1])
        self.assertIn("correlated-failures-then-success", found[1])

    def test_closed_incident_is_left_alone(self):

        self.grouped(*at(10, 5))

        with closing(open_database(self.config)) as conn:
            conn.execute("UPDATE incidents SET status = 'closed', resolution = 'test'")

        self.assertEqual(
            self.grouped(*at(10, 5), accepted(50))[2],
            ["correlated-failures-then-success"],
        )

    def test_without_any_address_alerts_are_grouped_by_host(self):

        lines = [win(n, minute=n).replace("198.51.100.7", "-") for n in range(5)]

        self.assertEqual(
            self.grouped(windows=lines),
            {1: ["windows-failed-logons", "windows-failed-logons-account"]},
        )

    def test_response_targets_only_an_address_a_rule_named(self):

        self.grouped(*at(10, 5))
        self.config._data["response"]["severities"] = ["MEDIUM"]

        self.assertEqual(actions.respond(self.config), ([], 0, 1))

    def test_upgrade_from_one_incident_per_alert(self):

        with closing(connect(self.config.database_path)) as conn:

            migrate.migrate(conn, migrations=migrate.load_migrations()[:6])

            stamp = "2026-11-04T10:00:00.000000Z"

            for number in (1, 2):
                conn.execute(
                    "INSERT INTO alerts (id, rule_id, entity_key, window_start, "
                    "last_event_at, severity, platform, source_ip, event_count, "
                    "message, created_at, updated_at) VALUES "
                    "(?, ?, 'x', ?, ?, 'HIGH', 'linux', '192.0.2.1', 5, 'm', ?, ?)",
                    (number, f"rule-{number}", stamp, stamp, stamp, stamp),
                )
                conn.execute(
                    "INSERT INTO incidents (alert_id, created_at) VALUES (?, ?)",
                    (number, stamp),
                )

            conn.execute(
                "INSERT INTO response_actions (incident_id, action_type, target, "
                "created_at) VALUES (1, 'block_ip', '192.0.2.1', ?)",
                (stamp,),
            )

        self.assertEqual(self.grouped(), {1: ["rule-1", "rule-2"]})


class ShowTests(ReportTestCase):

    def describe(self):

        with closing(open_database(self.config)) as conn:
            (row,) = incident_store.listed(conn, 10)
            return incidents.describe(conn, row, self.config.context)

    def test_everything_is_in_it(self):

        self.attack(25)
        incidents.generate(self.config)
        actions.respond(self.config)

        text = self.describe()

        for expected in (
            "INC-00001", "Status     open", "critical severity 85",
            "linux-brute-force-source", "failure  admin", "... and 6 more",
            "block_ip 198.51.100.7 (simulated)",
        ):
            self.assertIn(expected, text)

    def test_after_retention(self):

        self.attack()
        incidents.generate(self.config)

        with closing(open_database(self.config)) as conn:
            conn.execute("DELETE FROM events")

        self.assertIn("retention has deleted them", self.describe())

    def test_references(self):

        for text in ("INC-00012", "inc-12", " 12 "):
            self.assertEqual(incident_store.parse_ref(text), 12)

        for text in ("", "INC-", "x", "-1", "1.5", "\u0661"):
            self.assertIsNone(incident_store.parse_ref(text))


class ResponseTests(ReportTestCase):

    def test_only_qualifying_incidents_and_only_once(self):

        self.attack()
        incidents.generate(self.config)

        first = actions.respond(self.config)

        self.assertEqual((len(first.actions), first.not_qualifying), (1, 0))
        self.assertEqual(actions.respond(self.config).actions, [])

    def test_no_action_without_a_source_address(self):

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(n, ip="somehost") for n in range(3)] + [accepted(9, ip="somehost")],
        )
        self.detect("any")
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
        self.assertEqual(page[:4], (3, 1, 1, 1))
        self.assertEqual(totals.by_ip, [("198.51.100.7", 2)])

    def test_dashboard_escapes_log_content(self):

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(n, user="<script>") for n in range(3)]
            + [accepted(9, user="<script>")],
        )
        self.detect("any")
        incidents.generate(self.config)
        dashboard.generate(self.config)

        html = self.config.dashboard_file.read_text(encoding="utf-8")

        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_empty_database(self):

        self.assertEqual(summary.summarize(self.config).total, 0)
        self.assertEqual(incidents.generate(self.config), ([], [], 0))
        self.assertEqual(actions.respond(self.config), ([], 0, 0))
        self.assertEqual(dashboard.generate(self.config)[:4], (0, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
