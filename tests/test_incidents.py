"""Tests for incidents, response actions and reports (Stage 3, pass 3d)."""

from __future__ import annotations

import sqlite3
import unittest
from contextlib import closing

from test_alerts import at
from test_ingest import PipelineTestCase, accepted, failed, win

from homesoc import cases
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

        self.assertEqual(incidents.generate(self.config), (["INC-00001"], [], [], 1))

        for _ in range(3):
            self.attack()
            self.assertEqual(incidents.generate(self.config), ([], [], [], 1))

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

    def test_a_spray_leads_with_the_specific_finding(self):

        self.grouped(*(failed(n, user=f"u{n}") for n in range(6)))

        with closing(open_database(self.config)) as conn:
            (row,) = incident_store.listed(conn, 10)

        self.assertIn("password spraying", row["title"])

    def test_without_any_address_alerts_are_grouped_by_host(self):

        lines = [win(n, minute=n).replace("198.51.100.7", "-") for n in range(5)]

        self.assertEqual(
            self.grouped(windows=lines),
            {1: ["windows-failed-logons", "windows-failed-logons-account"]},
        )

    def test_response_targets_only_an_address_a_rule_named(self):

        self.config._data["rules"]["overrides"] = {
            "linux-failed-logins": {"response": ["block_ip"]},
            "linux-brute-force-source": {"enabled": False},
        }
        self.grouped(*at(10, 5))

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


class CaseTests(ReportTestCase):

    def setUp(self):

        super().setUp()

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))
        self.detect()
        incidents.generate(self.config)

        self.conn = open_database(self.config)
        self.addCleanup(self.conn.close)

    def close(self, resolution="test", ref="INC-00001"):
        cases.close(self.conn, ref, resolution, "a reason", "me", self.config.context)

    def status(self, number=1):

        row = incident_store.get(self.conn, number)

        return row["status"], row["resolution"]

    def history(self, number=1):

        return [
            (entry["actor"], entry["action"], entry["detail"])
            for entry in incident_store.history_of(self.conn, number)
        ]

    def more(self, *lines):

        self.write("auth_2026-11-04_13-00-00.log", [*at(10, 5), *lines])
        self.detect()

        return incidents.generate(self.config)

    def test_from_open_to_false_positive_with_every_step_recorded(self):
        """The roadmap's test for this stage."""

        cases.start(self.conn, "INC-00001", "", "me")
        self.assertEqual(self.status(), ("investigating", None))

        cases.add_note(self.conn, "inc-1", " was  bob\n", "me")
        self.close("false_positive")
        self.assertEqual(self.status(), ("closed", "false_positive"))

        self.assertEqual(
            self.history(),
            [
                ("homesoc", "opened", "Brute-force login activity from a single source IP"),
                ("me", "started", ""),
                ("me", "note", "was bob"),
                ("me", "closed", "false positive: a reason"),
            ],
        )

        with closing(open_database(self.config)) as conn:
            row = incident_store.get(conn, 1)
            text = incidents.describe(conn, row, self.config.context)

        self.assertIn("closed, false positive", text)
        self.assertIn("me  note: was bob", text)

    def test_impossible_changes_change_nothing(self):

        def attempt(function, *args):
            with self.assertRaises(cases.CaseError):
                function(self.conn, *args)

        context = self.config.context

        attempt(cases.reopen, "1", "why", "me", context)
        attempt(cases.add_note, "INC-7", "x", "me")
        attempt(cases.add_note, "1", "  ", "me")
        attempt(cases.add_note, "1", "x" * 2001, "me")
        attempt(cases.close, "1", "test", "", "me", context)
        attempt(cases.close, "1", "whatever", "x", "me", context)

        cases.start(self.conn, "1", "", "me")
        attempt(cases.start, "1", "", "me")

        self.close()
        attempt(cases.start, "1", "", "me")
        attempt(cases.close, "1", "test", "x", "me", context)

        self.assertEqual(len(self.history()), 3)

    def test_history_cannot_be_rewritten(self):

        for statement in (
            "UPDATE incident_history SET actor = 'x'",
            "DELETE FROM incident_history",
        ):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "cannot be"):
                self.conn.execute(statement)

    def test_closed_incident_reopens_when_the_attack_goes_on(self):

        self.close()

        result = self.more(*at(10, 3, first=20))

        self.assertEqual(result.reopened, ["INC-00001"])
        self.assertEqual(self.status(), ("open", None))
        self.assertEqual(self.history()[-1][1:], ("reopened", "activity continued"))

    def test_a_new_alert_can_continue_it_too(self):

        self.close()

        result = self.more(accepted(50))

        self.assertEqual((result.created, result.reopened), ([], ["INC-00001"]))

    def test_nothing_new_leaves_it_closed(self):

        self.close()

        self.assertEqual(self.more(), ([], [], [], 1))
        self.assertEqual(self.status()[0], "closed")

    def test_new_rule_about_old_activity_does_not_reopen(self):

        with closing(open_database(self.config)) as conn:
            conn.execute("DELETE FROM incident_alerts WHERE alert_id = 2")
            conn.execute("DELETE FROM alerts WHERE id = 2")

        self.close()

        result = self.more()

        self.assertEqual((result.extended, result.reopened), (["INC-00001"], []))
        self.assertEqual(self.status()[0], "closed")

    def test_false_positive_is_not_held_against_the_source(self):

        self.more(*at(14, 5))

        def reasons():
            return incident_store.get(self.conn, 2)["risk_factors"]

        self.assertIn("earlier attack", reasons())

        self.close("test")
        self.assertIn("earlier attack", reasons())

        cases.reopen(self.conn, "1", "wrong", "me", self.config.context)
        self.close("false_positive")
        self.assertNotIn("earlier attack", reasons())

        cases.reopen(self.conn, "1", "wrong again", "me", self.config.context)
        self.assertIn("earlier attack", reasons())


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

    def test_each_action_only_once(self):

        self.attack()
        incidents.generate(self.config)

        first = actions.respond(self.config)

        self.assertEqual((len(first.actions), first.no_response), (2, 0))
        self.assertEqual(actions.respond(self.config).actions, [])

    def test_rule_decides_the_response(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))
        self.config._data["rules"]["overrides"] = {
            "linux-brute-force-source": {"response": []}
        }
        self.detect()
        incidents.generate(self.config)

        self.assertEqual(actions.respond(self.config), ([], 1, 0))

        # Changed later: what an open incident calls for is looked up anew.

        self.config._data["rules"]["overrides"] = {}
        self.assertEqual(len(actions.respond(self.config).actions), 1)

    def test_nothing_is_blocked_without_a_source_address(self):

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(n, ip="somehost") for n in range(3)] + [accepted(9, ip="somehost")],
        )
        self.detect("any")
        incidents.generate(self.config)

        result = actions.respond(self.config)

        self.assertEqual((len(result.actions), result.no_target), (1, 1))  # a ticket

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
        self.assertEqual(page[:4], (3, 1, 1, 2))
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
        self.assertEqual(incidents.generate(self.config), ([], [], [], 0))
        self.assertEqual(actions.respond(self.config), ([], 0, 0))
        self.assertEqual(dashboard.generate(self.config)[:4], (0, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
