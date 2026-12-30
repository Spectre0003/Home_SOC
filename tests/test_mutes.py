"""Tests for muting known activity (Stage 7)."""

from __future__ import annotations

import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone

from test_alerts import at
from test_ingest import PipelineTestCase, accepted

from homesoc.common.config import Config
from homesoc.db import mutes, open_database
from homesoc.report import incidents

IP = "198.51.100.7"

# The attack made by at(10, 5) runs from 10:00:00 to 10:00:04.
ATTACK = datetime(2026, 11, 4, 10, tzinfo=timezone.utc)
BEFORE = ATTACK - timedelta(minutes=10)


class MuteTests(PipelineTestCase):

    def mute(self, start=BEFORE, length=timedelta(hours=1), **what):

        settings = {"source_ip": None, "user_name": None, "rule_id": None, **what}

        with closing(open_database(self.config)) as conn:
            return mutes.add(
                conn, length=length, actor="me", reason="test", now=start, **settings
            )

    def attack(self, *lines, name="auth_2026-11-04_12-00-00.log"):
        """How many alerts were announced and muted, and incidents opened."""

        self.write(name, lines or at(10, 5))

        found = self.detect()

        return len(found.new), found.muted, len(incidents.generate(self.config).created)

    def test_without_a_mute(self):
        self.assertEqual(self.attack(), (2, 0, 1))

    def test_muted_source_stays_quiet_but_is_recorded(self):

        self.mute(source_ip=IP)

        # Includes the alert about the whole host, by its likely source.
        self.assertEqual(self.attack(), (0, 2, 0))

        with closing(open_database(self.config)) as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM alerts WHERE risk > 0").fetchone()[0], 2
            )

    def test_another_source_is_not_muted(self):

        self.mute(source_ip="198.51.100.8")
        self.assertEqual(self.attack(), (2, 0, 1))

    def test_muted_rule(self):

        self.mute(rule_id="linux-brute-force-source")
        self.assertEqual(self.attack(), (1, 1, 1))

    def test_every_part_must_match(self):

        self.mute(source_ip=IP, user_name="bob")
        self.assertEqual(self.attack(*at(10, 3), accepted(9)), (1, 0, 1))

    def test_account_in_any_case(self):

        self.mute(user_name="ADMIN")
        self.assertEqual(self.attack(*at(10, 3), accepted(9)), (0, 1, 0))

    def test_cannot_hide_what_already_happened(self):

        self.mute(source_ip=IP, start=ATTACK + timedelta(seconds=2))
        self.assertEqual(self.attack(), (2, 0, 1))

    def test_attack_that_outlasts_the_mute_is_shown(self):

        self.mute(source_ip=IP)
        self.assertEqual(self.attack()[2], 0)

        # 55 minutes later, in the same burst, but after the mute's end.
        later = [
            line.replace("T10:00:", "T10:55:") for line in at(10, 3, first=20)
        ]

        self.assertEqual(
            self.attack(*at(10, 5), *later, name="auth_2026-11-04_13-00-00.log")[2], 1
        )

    def test_ending_a_mute_does_not_bring_back_what_it_covered(self):

        now = datetime.now(timezone.utc)
        number = self.mute(source_ip=IP, start=now, length=timedelta(hours=1))

        with closing(open_database(self.config)) as conn:

            self.assertEqual(len(mutes.active(conn)), 1)
            self.assertTrue(mutes.end(conn, number))
            self.assertFalse(mutes.end(conn, number))
            self.assertEqual(mutes.active(conn), [])

            (row,) = mutes.all_mutes(conn)

        self.assertLess(row["ends_at"], row["until"])


class OldResponseSettingTests(PipelineTestCase):

    def test_it_is_explained(self):

        path = self.config.home / "config.yaml"

        for text, expected in (
            ("response: {severities: [CRITICAL], action_type: block_ip}", "can be deleted"),
            ("response: {severities: [HIGH]}", "differed from the default"),
        ):
            path.write_text(text)
            config = Config.load(path)

            self.assertEqual(config.unknown_keys, [])
            self.assertIn(expected, config.notices[0])


if __name__ == "__main__":
    unittest.main()
