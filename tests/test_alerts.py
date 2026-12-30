"""Tests for alert storage and correlation (Stage 3, pass 3c)."""

from __future__ import annotations

import random
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone

from homesoc.db import alerts as alert_store
from homesoc.db import open_database
from homesoc.detect import engine
from homesoc.parse.event import Event
from homesoc.rules import loader
from test_ingest import PipelineTestCase, accepted, failed, win


SUDO_FAILURE = (
    "2026-11-04T10:00:30.000000+00:00 soc sudo: pam_unix(sudo:auth): "
    "authentication failure; logname= uid=1000 user=alice"
)

T0 = datetime(2026, 11, 4, 10, tzinfo=timezone.utc)


def event(seconds, outcome="failure", user="admin", ip="198.51.100.7"):
    return Event.create(
        timestamp=T0 + timedelta(seconds=seconds),
        platform="linux",
        category="authentication",
        action="ssh_login",
        outcome=outcome,
        raw=f"{seconds} {outcome} {user} {ip}",
        user=user,
        source_ip=ip,
        host="soc",
    )


def at(hour, count, first=0):
    """*count* failed logins, one second apart, starting at *hour*."""

    return [
        failed(n).replace("T10:00:", f"T{hour:02d}:00:").replace("sshd[", f"sshd[{hour}")
        for n in range(first, first + count)
    ]


class AlertTestCase(PipelineTestCase):

    def stored(self):

        with closing(open_database(self.config)) as conn:
            return alert_store.recent(conn, 1000)


class RepeatedRunTests(AlertTestCase):

    def test_same_events_alert_once(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))

        self.assertEqual(len(self.detect("linux").new), 2)
        self.assertEqual(self.detect("linux").new, [])

        self.assertEqual(len(self.stored()), 2)

    def test_growing_burst_updates_its_alert(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5))
        self.detect("linux")

        self.write("auth_2026-11-04_13-00-00.log", at(10, 9))
        self.assertEqual(self.detect("linux").new, [])

        self.assertEqual({row["event_count"] for row in self.stored()}, {9})
        self.assertTrue(any("(9 failed" in r["message"] for r in self.stored()))

    def test_later_burst_is_a_new_alert(self):

        self.write("auth_2026-11-04_18-00-00.log", at(10, 5) + at(14, 6))

        self.detect("linux")

        self.assertEqual(
            sorted(row["event_count"] for row in self.stored()), [5, 5, 6, 6]
        )

    def test_failures_spread_over_separate_bursts_stay_below_threshold(self):

        self.write("auth_2026-11-04_18-00-00.log", at(10, 3) + at(14, 3))

        self.assertEqual(self.detect("linux").new, [])

    def test_late_events_extend_the_alert_backwards(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5, first=20))
        self.detect("linux")

        self.write("auth_2026-11-04_13-00-00.log", at(10, 25))
        self.assertEqual(self.detect("linux").new, [])

        self.assertEqual(len(self.stored()), 2)
        self.assertTrue(
            all(r["window_start"].startswith("2026-11-04T10:00:00") for r in self.stored())
        )

    def test_pruned_events_do_not_shrink_an_alert(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 9))
        self.detect("linux")

        with closing(open_database(self.config)) as conn:
            conn.execute("DELETE FROM events WHERE timestamp < '2026-11-04T10:00:03'")

        self.assertEqual(self.detect("linux").new, [])
        self.assertEqual({row["event_count"] for row in self.stored()}, {9})

    def test_windows_alert_fields(self):

        self.write(
            "windows_2026-11-04_12-00-00.log", [win(n, minute=n) for n in range(3)]
        )
        self.detect("windows")

        (row,) = self.stored()

        self.assertEqual(row["rule_id"], "windows-failed-logons-account")
        self.assertEqual((row["user_name"], row["source_ip"]), ("bob", None))


class RuleTests(AlertTestCase):

    def test_each_v13_detection_fires(self):

        self.write("auth_2026-11-04_12-00-00.log", at(10, 5) + [accepted(9), SUDO_FAILURE])
        self.write(
            "windows_2026-11-04_12-00-00.log", [win(n, minute=n) for n in range(5)]
        )

        self.detect("linux")
        self.detect("windows")
        self.detect("any")

        self.assertEqual(
            {row["rule_id"] for row in self.stored()},
            {
                "linux-failed-logins",
                "linux-brute-force-source",
                "linux-sudo-failure",
                "windows-failed-logons",
                "windows-failed-logons-account",
                "correlated-failures-then-success",
            },
        )


class CorrelationTests(AlertTestCase):

    def test_windowed_search_equals_comparing_everything(self):

        rng = random.Random(7)

        events = sorted(
            (
                event(
                    rng.randint(0, 3000),
                    rng.choice(["failure", "failure", "success"]),
                    rng.choice(["admin", "bob", None]),
                    rng.choice(["198.51.100.7", "198.51.100.8", None]),
                )
                for _ in range(600)
            ),
            key=lambda e: e.timestamp,
        )

        (rule,) = [r for r in loader.load(self.config) if r.type == "sequence"]

        def related(success, failure):
            """The v1.3 matching rule, written out independently."""

            return (
                timedelta(0)
                < success.timestamp - failure.timestamp
                <= timedelta(minutes=5)
                and (
                    None in (success.source.ip, failure.source.ip)
                    or success.source.ip == failure.source.ip
                )
                and (
                    None in (success.user.name, failure.user.name)
                    or success.user.name == failure.user.name
                )
            )

        expected = []

        for success in (e for e in events if e.is_success):

            hits = [e for e in events if e.is_failure and related(success, e)]

            if len(hits) >= 3:
                expected.append((success, hits))

        self.assertGreater(len(expected), 20)
        self.assertEqual(engine.find_sequences(rule, events), expected)

    def test_reconnects_after_one_attack_are_one_alert(self):

        lines = [failed(1), failed(2), failed(3), accepted(9), accepted(20)]

        self.write("auth_2026-11-04_12-00-00.log", lines)

        self.assertEqual(len(self.detect("any").new), 1)

        self.write("auth_2026-11-04_13-00-00.log", lines + [accepted(30)])

        self.assertEqual(self.detect("any").new, [])
        self.assertEqual(len(self.stored()), 1)
        self.assertIn("T10:00:30", self.stored()[0]["last_event_at"])

    def test_different_accounts_are_different_alerts(self):

        lines = [failed(n, user=u) for u, n0 in (("a", 0), ("b", 10)) for n in range(n0, n0 + 3)]
        lines += [accepted(40, user="a"), accepted(41, user="b")]

        self.write("auth_2026-11-04_12-00-00.log", lines)

        self.assertEqual(len(self.detect("any").new), 2)


class BurstTests(unittest.TestCase):

    def test_gap_is_inclusive(self):

        found = engine.bursts(
            [event(0), event(60), event(121)], timedelta(seconds=60)
        )

        self.assertEqual([len(burst) for burst in found], [2, 1])


if __name__ == "__main__":
    unittest.main()
