"""Tests for the operational metrics (Stage 9)."""

from __future__ import annotations

import unittest
from contextlib import closing

from test_ingest import PipelineTestCase, failed, win

from homesoc import cases
from homesoc.db import open_database
from homesoc.report import incidents, metrics

LINUX_IP = "203.0.113.9"


class DurationTests(unittest.TestCase):

    def test_format(self):

        self.assertEqual(metrics.format_duration(None), "\u2014")
        self.assertEqual(metrics.format_duration(5), "5s")
        self.assertEqual(metrics.format_duration(125), "2m 5s")
        self.assertEqual(metrics.format_duration(3700), "1h 1m")
        self.assertEqual(metrics.format_duration(90061), "1d 1h")


class MetricsTestCase(PipelineTestCase):

    def build(self):
        """A Linux incident (INC-00001) and a Windows one (INC-00002)."""

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(second, ip=LINUX_IP) for second in range(10, 16)],
        )
        self.write(
            "windows_2026-11-05_09-00-00.log", [win(record) for record in range(1, 7)]
        )
        self.detect()
        incidents.generate(self.config)


class OverTimeTests(MetricsTestCase):

    def test_days_have_the_right_counts(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            per_day = dict(metrics.alerts_per_day(conn))
            days, series = metrics.incidents_per_day_by_severity(conn)

        self.assertIn("2026-11-04", per_day)
        self.assertTrue(days)
        self.assertTrue(series)   # at least one severity is present


class LatencyTests(MetricsTestCase):

    def test_detection_latency_covers_every_alert(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            latency = metrics.detection_latency(conn)
            total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

        self.assertEqual(latency.count, total)
        self.assertGreaterEqual(latency.average_seconds, 0)

    def test_resolution_time_needs_a_closed_incident(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            self.assertIsNone(metrics.resolution_time(conn))
            cases.close(conn, "1", "confirmed", "real", "me", self.config.context)

        with closing(open_database(self.config)) as conn:
            resolved = metrics.resolution_time(conn)

        self.assertEqual(resolved.count, 1)
        self.assertGreaterEqual(resolved.average_seconds, 0)


class EfficacyTests(MetricsTestCase):

    def test_rate_is_none_until_judged(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            efficacy = {rule.rule_id: rule for rule in metrics.rule_efficacy(conn)}

        self.assertIsNone(efficacy["linux-brute-force-source"].false_positive_rate)
        self.assertEqual(efficacy["linux-brute-force-source"].total, 1)

    def test_resolutions_are_counted(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            cases.close(conn, "1", "confirmed", "real", "me", self.config.context)
            cases.close(conn, "2", "false_positive", "noise", "me", self.config.context)
            efficacy = {rule.rule_id: rule for rule in metrics.rule_efficacy(conn)}

        self.assertEqual(efficacy["linux-brute-force-source"].confirmed, 1)
        self.assertEqual(efficacy["linux-brute-force-source"].false_positive, 0)
        self.assertEqual(efficacy["windows-failed-logons"].false_positive, 1)
        self.assertEqual(efficacy["windows-failed-logons"].false_positive_rate, 1.0)


class SourceTests(MetricsTestCase):

    def test_summary(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            rows = metrics.source_summary(conn)

        sources = {row.ip: row for row in rows}

        self.assertIn(LINUX_IP, sources)
        self.assertEqual(sources[LINUX_IP].incidents, 1)
        self.assertGreaterEqual(sources[LINUX_IP].alerts, 1)
        # The riskiest source is listed first.
        self.assertEqual(rows[0].max_risk, max(row.max_risk for row in rows))


if __name__ == "__main__":
    unittest.main()
