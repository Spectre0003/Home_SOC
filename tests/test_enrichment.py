"""Tests for network context and risk scores (Stage 6)."""

from __future__ import annotations

import dataclasses
import unittest
from contextlib import closing

from test_ingest import PipelineTestCase

from homesoc.common.config import DEFAULTS, Config, ConfigError, _deep_merge
from homesoc.db import alerts as alert_store
from homesoc.db import incidents as incident_store
from homesoc.db import open_database
from homesoc.enrich import attack, context, scoring
from homesoc.report import dashboard, incidents
from homesoc.rules import loader


def read(**settings):
    return context.read({**DEFAULTS["enrichment"], **settings})


def alert(**changes):

    return {
        "severity": "HIGH",
        "host": "soc",
        "user_name": None,
        "source_ip": "192.168.8.128",
        "source_history": "seen",
        **changes,
    }


def login(day, second, outcome="Failed", user="admin", ip="192.0.2.7"):

    return (
        f"2026-11-{day:02d}T10:00:{second:02d}.000000+00:00 soc sshd[{second}]: "
        f"{outcome} password for {user} from {ip} port 4{second:04d} ssh2"
    )


ATTACK = [login(10, n) for n in range(5)]


class ContextTests(unittest.TestCase):

    def test_finding_machines(self):

        found = read(
            assets={
                "server": {"hosts": ["soc"], "addresses": ["192.168.8.10"], "role": "SOC"},
                "plain": None,
            }
        )

        self.assertEqual(found.asset_for_host("SOC").name, "server")
        self.assertEqual(found.asset_for_host("server.home.lan").name, "server")
        self.assertEqual(found.asset_for_address("192.168.8.10").label, "server, SOC")
        self.assertEqual(found.asset_for_host("plain").label, "plain")
        self.assertIsNone(found.asset_for_host(None))
        self.assertIsNone(found.asset_for_address("192.168.8.11"))

    def test_mistakes_are_reported(self):

        for settings, expected in (
            ({"assets": []}, "set of machines"),
            ({"assets": {"a": "x"}}, "set of settings"),
            ({"assets": {"a": {"adress": []}}}, "adress is not a setting"),
            ({"assets": {"a": {"criticality": "top"}}}, "low, normal or high"),
            ({"assets": {"a": {"role": 5}}}, "role must be text"),
            ({"assets": {"a": {"addresses": ["1.2.3"]}}}, "is not an address"),
            ({"assets": {"a": {"addresses": "1.2.3.4"}}}, "list of text"),
            ({"assets": {"a": {"hosts": ["b"]}, "b": {}}}, "listed twice"),
            (
                {"assets": {"a": {"addresses": ["10.0.0.1"]}, "b": {"addresses": ["10.0.0.1"]}}},
                "listed twice",
            ),
            ({"privileged_accounts": "root"}, "list of text"),
            ({"blocklist": "/nonexistent"}, "No such file"),
            ({"blocklist": 5}, "path or null"),
        ):
            with self.subTest(settings), self.assertRaisesRegex(
                context.ContextError, expected
            ):
                read(**settings)

    def test_config_reports_them_too(self):

        with self.assertRaisesRegex(ConfigError, "criticality"):
            Config(
                _deep_merge(
                    DEFAULTS, {"enrichment": {"assets": {"a": {"criticality": 1}}}}
                )
            )


class ScoreTests(unittest.TestCase):

    ASSETS = {
        "soc": {"criticality": "high"},
        "test-vm": {"criticality": "low"},
        "desk": {},
    }

    def points(self, **changes):

        risk, factors = scoring.score(alert(**changes), read(assets=self.ASSETS))

        self.assertEqual(risk, max(0, min(100, sum(p for _, p in factors))))

        return risk

    def test_each_fact(self):

        base = self.points(host="desk")

        for changes, difference in (
            ({"host": "soc"}, scoring.IMPORTANT_MACHINE),
            ({"host": "test-vm"}, scoring.UNIMPORTANT_MACHINE),
            ({"host": "desk, soc"}, scoring.IMPORTANT_MACHINE),
            ({"host": "desk, test-vm"}, 0),
            ({"host": None}, 0),
            ({"user_name": "Administrator"}, scoring.PRIVILEGED_ACCOUNT),
            ({"user_name": "bob"}, 0),
            ({"source_ip": "8.8.8.8"}, scoring.PUBLIC_SOURCE),
            ({"source_ip": None}, 0),
            ({"source_history": "new"}, scoring.NEW_SOURCE),
            ({"source_history": "usual"}, scoring.USUAL_SOURCE),
            ({"source_history": "unknown"}, 0),
        ):
            with self.subTest(changes):
                self.assertEqual(
                    self.points(**{"host": "desk", **changes}) - base, difference
                )

    def test_limits(self):

        worst = dict(host="soc", user_name="root", source_ip="8.8.8.8", source_history="new")

        self.assertEqual(self.points(severity="CRITICAL", **worst), 100)
        self.assertEqual(
            self.points(severity="INFO", host="test-vm", source_history="usual"), 0
        )

    def test_explanation(self):

        _, factors = scoring.score(
            alert(user_name="root", source_history="usual"), read()
        )

        self.assertEqual(
            scoring.explain(factors),
            "high severity 65, privileged account (root) +10, "
            "source with regular logins -15",
        )


class PipelineTests(PipelineTestCase):

    def alerts(self):

        with closing(open_database(self.config)) as conn:
            return {row["rule_id"]: row for row in alert_store.all_alerts(conn)}

    def history_after(self, *earlier, attack=ATTACK, rule="linux-brute-force-source"):

        self.write("auth_2026-11-12_00-00-00.log", [*earlier, *attack])
        self.detect("linux")

        return self.alerts()[rule]["source_history"]

    def enrich(self, **settings):

        self.config.context = read(**settings)

    def test_no_history_to_judge_by(self):

        self.assertEqual(self.history_after(), "unknown")

    def test_new_source(self):

        self.assertEqual(self.history_after(login(5, 1, ip="192.0.2.99")), "new")

    def test_seen_source(self):

        self.assertEqual(self.history_after(login(5, 1)), "seen")

    def test_usual_source_needs_logins_on_three_days(self):

        days = [login(day, 1, "Accepted") for day in (5, 6, 7)]

        self.assertEqual(self.history_after(*days), "usual")

    def test_one_busy_day_does_not_make_a_source_usual(self):

        logins = [login(5, n, "Accepted") for n in range(20)]

        self.assertEqual(self.history_after(*logins), "seen")

    def test_logins_during_the_attack_do_not_count(self):

        attack = ATTACK + [login(day, 1, "Accepted") for day in (11, 12, 13)]

        self.assertEqual(
            self.history_after(login(5, 1, ip="192.0.2.99"), attack=attack), "new"
        )

    def test_another_accounts_logins_do_not_vouch_for_this_one(self):

        days = [login(day, 1, "Accepted", user="bob") for day in (5, 6, 7)]
        self.write(
            "auth_2026-11-12_00-00-00.log",
            [*days, *ATTACK, login(10, 9, "Accepted")],
        )
        self.detect("any")

        (row,) = self.alerts().values()

        self.assertEqual((row["user_name"], row["source_history"]), ("admin", "seen"))

    def test_breaking_in_does_not_earn_trust(self):
        """
        Found on the real lab: Kali had guessed a password in August, and
        its later logins made it a usual source with 15 points off.
        """

        break_in = [*(login(1, n) for n in range(5)), login(1, 9, "Accepted")]
        logins = [login(day, 1, "Accepted") for day in (2, 3, 4, 5)]

        self.write("auth_2026-11-12_00-00-00.log", [*break_in, *logins, *ATTACK])
        self.detect()

        with closing(open_database(self.config)) as conn:
            first, second = [
                row
                for row in alert_store.all_alerts(conn)
                if row["rule_id"] == "linux-brute-force-source"
            ]

        self.assertEqual(second["source_history"], "usual")
        self.assertIn("source of an earlier attack", second["risk_factors"])
        self.assertNotIn("regular logins", second["risk_factors"])
        self.assertEqual(second["risk"] - first["risk"], scoring.REPEAT_SOURCE)

        # Alerts from one attack don't count against each other.
        self.assertNotIn("earlier attack", first["risk_factors"])

    def test_history_is_kept_when_its_events_are_gone(self):

        self.assertEqual(self.history_after(login(5, 1, ip="192.0.2.99")), "new")

        with closing(open_database(self.config)) as conn:
            conn.execute("DELETE FROM events")

        self.detect()

        self.assertEqual(
            self.alerts()["linux-brute-force-source"]["source_history"], "new"
        )

    def test_describing_a_machine_later_changes_stored_scores(self):

        self.history_after()
        before = self.alerts()["linux-brute-force-source"]

        self.assertEqual(before["host"], "soc")

        self.enrich(assets={"soc": {"criticality": "high"}})
        self.assertEqual(self.detect().new, [])

        after = self.alerts()["linux-brute-force-source"]

        self.assertEqual(after["risk"] - before["risk"], scoring.IMPORTANT_MACHINE)
        self.assertIn("important machine (soc)", after["risk_factors"])

    def test_two_incidents_from_one_rule_rank_differently(self):
        """The roadmap's test for this stage."""

        listed = self.config.home / "blocklist.txt"
        listed.write_text("# hostile\n203.0.113.0/24  # scanner\n\n192.0.2.250\n")
        self.enrich(blocklist=str(listed))

        self.history_after(
            attack=ATTACK + [login(11, n, ip="203.0.113.5") for n in range(5)]
        )
        incidents.generate(self.config)

        with closing(open_database(self.config)) as conn:
            rows = [
                row
                for row in incident_store.riskiest(conn, 10)
                if row["title"].startswith("Brute")
            ]

        self.assertEqual(
            [row["source_ip"] for row in rows], ["203.0.113.5", "192.0.2.7"]
        )
        self.assertGreater(rows[0]["risk"], rows[1]["risk"])
        self.assertIn("blocklisted source (scanner)", rows[0]["risk_factors"])

    def test_dashboard_names_machines_and_explains_scores(self):

        self.enrich(assets={"<b>kali": {"addresses": ["192.0.2.7"]}})
        self.history_after()
        incidents.generate(self.config)
        dashboard.generate(self.config)

        page = self.config.dashboard_file.read_text(encoding="utf-8")

        self.assertIn("&lt;b&gt;kali", page)
        self.assertNotIn("<b>kali", page)
        self.assertIn("high severity 65", page)


class CoverageTests(unittest.TestCase):

    def setUp(self):

        self.rules = loader.load_files(loader.rule_files(loader.BUILTIN_DIR))

    def test_built_in_techniques_have_names(self):

        for item in attack.coverage(self.rules):
            self.assertIsNotNone(item.name, item.technique)

    def test_disabled_rules_do_not_count(self):

        rules = [
            dataclasses.replace(rule, enabled=rule.technique != "T1133")
            for rule in self.rules
        ]

        self.assertNotIn("T1133", [c.technique for c in attack.coverage(rules)])

    def test_layer(self):

        layer = attack.navigator_layer(attack.coverage(self.rules))

        found = {entry["techniqueID"]: entry for entry in layer["techniques"]}

        self.assertEqual(found["T1110.003"]["score"], 2)
        self.assertTrue(found["T1110"]["showSubtechniques"])

        # Shown only so that T1548.003 can be seen; it is not covered.
        self.assertNotIn("score", found["T1548"])
        self.assertEqual(layer["versions"]["layer"], "4.5")

        self.assertEqual(attack.navigator_layer([])["techniques"], [])


if __name__ == "__main__":
    unittest.main()
