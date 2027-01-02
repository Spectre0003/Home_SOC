"""Tests for the rule engine (Stage 4, pass 4b)."""

from __future__ import annotations

import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import yaml
from test_alerts import at, event
from test_ingest import PipelineTestCase
from test_rules import SEQUENCE, build

from homesoc.cli import main
from homesoc.common.log import reset_logging
from homesoc.db import alerts as alert_store
from homesoc.db import migrate, open_database
from homesoc.db.connection import connect
from homesoc.detect import engine
from homesoc.rules.loader import RuleError


class EvaluateTests(unittest.TestCase):

    def test_threshold_boundary(self):

        rule = build(threshold=3)

        self.assertEqual(engine.evaluate(rule, [event(1), event(2)]), [])

        (alert,) = engine.evaluate(rule, [event(1), event(2), event(3)])

        self.assertEqual(alert.message, "3 from 198.51.100.7")
        self.assertEqual(alert.source_ip, "198.51.100.7")
        self.assertIsNone(alert.user_name)

    def test_distinct_counts_values_not_events(self):

        rule = build(threshold=3, distinct="user.name")

        same = [event(n, user="bob") for n in range(10)]
        self.assertEqual(engine.evaluate(rule, same), [])

        spray = [event(n, user=u) for n, u in enumerate(["a", "b", "b", None, "c"])]
        (alert,) = engine.evaluate(rule, spray)

        self.assertEqual(alert.message, "3 from 198.51.100.7")
        self.assertEqual(alert.event_count, 5)

    def test_events_without_the_group_field_are_left_out(self):

        events = [event(n, ip=None) for n in range(9)]

        self.assertEqual(engine.evaluate(build(), events), [])

    def test_other_platforms_are_ignored(self):

        events = [event(n) for n in range(9)]

        self.assertEqual(engine.evaluate(build(platform="windows"), events), [])
        self.assertEqual(len(engine.evaluate(build(platform="any"), events)), 1)

    def test_several_group_fields(self):

        rule = build(
            group_by=["user.name", "source.ip"], message="{user.name}/{source.ip}"
        )
        events = [event(n, user="ab"[n % 2]) for n in range(10)]

        self.assertEqual(
            sorted(alert.entity_key for alert in engine.evaluate(rule, events)),
            ["a@198.51.100.7", "b@198.51.100.7"],
        )

    def test_sequence_needs_its_order_and_window(self):

        rule = build(SEQUENCE)
        failures = [event(1), event(2), event(3)]

        self.assertEqual(engine.evaluate(rule, failures), [])
        self.assertEqual(
            len(engine.evaluate(rule, failures + [event(303, "success")])), 0
        )
        self.assertEqual(
            len(engine.evaluate(rule, failures + [event(301, "success")])), 1
        )
        self.assertEqual(
            engine.evaluate(rule, [event(0, "success")] + failures), []
        )

    def test_log_content_is_not_treated_as_a_placeholder(self):

        rule = build(group_by=["user.name"], message="{count} for {user.name}")

        (alert,) = engine.evaluate(
            rule, [event(n, user="{count}") for n in range(5)]
        )

        self.assertEqual(alert.message, "5 for {count}")


class RunTests(PipelineTestCase):

    def configure(self, **rules):

        self.config._data["rules"].update(rules)

    def test_new_rule_needs_only_a_file(self):

        folder = Path(self.config.home) / "mine"
        folder.mkdir()

        self.write("auth_2026-11-04_12-00-00.log", at(10, 2))
        self.assertEqual(self.detect().new, [])

        rule = dict(
            id="two-failures",
            title="Two failures",
            description="Test.",
            type="threshold",
            platform="linux",
            severity="low",
            technique="T1110",
            match={"event.outcome": "failure"},
            group_by=["source.ip"],
            threshold=2,
            gap="1m",
            message="Two from {source.ip}",
        )
        (folder / "two-failures.yml").write_text(yaml.safe_dump(rule))
        self.configure(directory=str(folder))

        self.assertEqual(self.detect().new, ["Two from 198.51.100.7"])

    def test_disabled_rule_does_not_run(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))
        self.configure(overrides={"linux-failed-logins": {"enabled": False}})

        self.assertEqual(len(self.detect().new), 1)

    def test_invalid_rule_stops_detection(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))
        self.configure(overrides={"linux-failed-logins": {"threshold": "x"}})

        with self.assertRaises(RuleError):
            self.detect()

    def test_cli_reports_an_invalid_rule_without_a_traceback(self):

        with tempfile.TemporaryDirectory() as tmp:

            path = Path(tmp, "config.yaml")
            path.write_text(
                yaml.safe_dump(
                    {
                        "paths": {"home": tmp},
                        "logging": {"to_file": False},
                        "rules": {"overrides": {"nope": {}}},
                    }
                )
            )

            self.addCleanup(reset_logging)

            with self.assertLogs("homesoc", "ERROR") as logs:
                self.assertEqual(main(["-c", str(path), "analyze"]), 1)

        self.assertIn("no such rule", "\n".join(logs.output))
        self.assertNotIn("Traceback", "".join(logs.output))


class UpgradeTests(PipelineTestCase):

    def test_v13_alerts_are_recognised_and_completed(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))

        # An alert exactly as v1.3 stored it.

        stamp = "2026-11-04T10:00:00.000000Z"

        with closing(connect(self.config.database_path)) as conn:

            migrate.migrate(conn, migrations=migrate.load_migrations()[:4])

            conn.execute(
                "INSERT INTO alerts (rule_id, entity_key, window_start, "
                "last_event_at, severity, platform, source_ip, event_count, "
                "message, created_at, updated_at) VALUES "
                "('linux-brute-force-source', '198.51.100.7', ?, "
                "'2026-11-04T10:00:04.000000Z', 'HIGH', 'Linux', "
                "'198.51.100.7', 5, 'old', ?, ?)",
                (stamp, stamp, stamp),
            )

        result = self.detect()

        self.assertEqual((len(result.new), result.unchanged), (1, 1))

        with closing(open_database(self.config)) as conn:
            rows = {r["rule_id"]: r for r in alert_store.recent(conn, 10)}

        old = rows["linux-brute-force-source"]

        self.assertEqual(old["technique"], "T1110.001")
        self.assertEqual(old["title"], "Brute-force login activity from a single source IP")
        self.assertEqual(old["platform"], "linux")


if __name__ == "__main__":
    unittest.main()
