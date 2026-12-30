"""Tests for the rule format and loader (Stage 4, pass 4a)."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from homesoc.common.config import Config
from homesoc.parse.event import Event
from homesoc.rules import loader
from homesoc.rules.loader import RuleError, parse_rule

THRESHOLD = {
    "id": "a-rule",
    "title": "A rule",
    "description": "For tests.",
    "type": "threshold",
    "platform": "linux",
    "severity": "high",
    "technique": "T1110",
    "match": {"event.outcome": "failure"},
    "group_by": ["source.ip"],
    "threshold": 5,
    "gap": "60m",
    "message": "{count} from {source.ip}",
}

SEQUENCE = {
    key: value
    for key, value in THRESHOLD.items()
    if key not in ("match", "threshold", "gap")
}
SEQUENCE.update(
    {
        "type": "sequence",
        "first": {"match": {"event.outcome": "failure"}, "at_least": 3},
        "then": {"event.outcome": "success"},
        "within": "5m",
    }
)


def build(base=THRESHOLD, drop=(), **changes):

    data = {k: v for k, v in {**base, **changes}.items() if k not in drop}

    return parse_rule(yaml.safe_dump(data), "a-rule.yml")


def event(**fields):

    values = dict(
        timestamp=datetime(2026, 11, 4, tzinfo=timezone.utc),
        platform="linux",
        category="authentication",
        action="ssh_login",
        outcome="failure",
        raw="x",
    )

    return Event.create(**{**values, **fields})


class RuleTestCase(unittest.TestCase):

    def assertProblem(self, text, *args, **changes):
        """Building the rule fails with exactly one problem, about *text*."""

        with self.assertRaises(RuleError) as caught:
            build(*args, **changes)

        self.assertEqual(len(caught.exception.problems), 1, caught.exception)
        self.assertIn(text, caught.exception.problems[0])


class BuiltinRuleTests(RuleTestCase):

    def test_shipped_rules_are_valid(self):

        rules = loader.load_files(loader.rule_files(loader.BUILTIN_DIR))

        self.assertGreaterEqual(len(rules), 6)

        for rule in rules:
            self.assertTrue(rule.false_positives, rule.rule_id)


class ConfigTests(RuleTestCase):

    def config(self, text):

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.tmp = Path(tmp.name)

        path = self.tmp / "config.yaml"
        path.write_text(text.replace("TMP", tmp.name))

        return Config.load(path)

    def rule(self, config, rule_id="linux-failed-logins"):

        return {rule.rule_id: rule for rule in loader.load(config)}[rule_id]

    def overriding(self, rule_id, **settings):

        return self.config(
            yaml.safe_dump({"rules": {"overrides": {rule_id: settings}}})
        )

    def test_override(self):

        rule = self.rule(
            self.overriding(
                "linux-failed-logins", threshold=9, gap="2h", severity="low"
            )
        )

        self.assertEqual((rule.threshold, rule.gap), (9, timedelta(hours=2)))
        self.assertEqual(rule.severity.name, "LOW")

        name = "correlated-failures-then-success"
        rule = self.rule(self.overriding(name, threshold=4, within="10m"), name)

        self.assertEqual((rule.threshold, rule.within), (4, timedelta(minutes=10)))

        rule = self.rule(self.overriding("linux-sudo-failure", enabled=False), "linux-sudo-failure")
        self.assertFalse(rule.enabled)

    def test_bad_overrides(self):

        for rule_id, settings, expected in (
            ("linux-failed-login", {"threshold": 9}, "did you mean 'linux-failed-logins'?"),
            ("linux-failed-logins", {"match": {}}, "cannot be overridden"),
            ("linux-failed-logins", {"within": "5m"}, "cannot be overridden"),
            ("linux-failed-logins", {"threshold": 0}, "rules.overrides): threshold"),
        ):
            with self.subTest(settings), self.assertRaises(RuleError) as caught:
                loader.load(self.overriding(rule_id, **settings))

            self.assertIn(expected, str(caught.exception))
            self.assertEqual(len(caught.exception.problems), 1)

    def test_own_rules_are_added(self):

        config = self.config("rules:\n  directory: TMP/mine\n")

        with self.assertRaisesRegex(RuleError, "no such folder"):
            loader.load(config)

        (self.tmp / "mine").mkdir()
        (self.tmp / "mine" / "a-rule.yml").write_text(yaml.safe_dump(THRESHOLD))

        self.assertEqual(self.rule(config, "a-rule").threshold, 5)
        self.assertEqual(self.rule(config).threshold, 5)

    def test_v13_settings_someone_changed_are_kept(self):

        config = self.config(
            "detection:\n  burst_gap_minutes: 30\n  linux:\n"
            "    failed_login_threshold: 8\n    bruteforce_per_ip_threshold: 5\n"
            "correlation:\n  window_minutes: 7\n  min_failures: 3\n"
        )

        rule = self.rule(config)
        self.assertEqual((rule.threshold, rule.gap), (8, timedelta(minutes=30)))

        rule = self.rule(config, "linux-brute-force-source")
        self.assertEqual((rule.threshold, rule.gap), (5, timedelta(minutes=30)))

        rule = self.rule(config, "correlated-failures-then-success")
        self.assertEqual((rule.threshold, rule.within), (3, timedelta(minutes=7)))

        self.assertEqual(config.unknown_keys, [])

    def test_v13_defaults_become_nothing(self):

        config = self.config(
            "detection:\n  burst_gap_minutes: 60\n  linux:\n"
            "    failed_login_threshold: 5\n    typo: 1\n"
            "correlation:\n  window_minutes: 5\n"
        )

        self.assertEqual(config.get("rules.overrides"), {})
        self.assertEqual(config.unknown_keys, ["detection"])
        self.assertEqual(len(config.notices), 1)


class ValidRuleTests(RuleTestCase):

    def test_threshold(self):

        rule = build(distinct="user.name")

        self.assertEqual(rule.gap, timedelta(hours=1))
        self.assertEqual((rule.threshold, rule.distinct), (5, "user.name"))
        self.assertTrue(rule.enabled)

    def test_sequence(self):

        rule = build(SEQUENCE, platform="any")

        self.assertEqual(rule.within, timedelta(minutes=5))
        self.assertEqual(rule.threshold, 3)
        self.assertIsNone(rule.platform)
        self.assertTrue(rule.then.matches(event(outcome="success")))

    def test_conditions(self):

        def matches(condition, **fields):
            return build(match=condition).match.matches(event(**fields))

        self.assertTrue(matches({"user.name": "bob"}, user="bob"))
        self.assertFalse(matches({"user.name": "bob"}, user="eve"))
        self.assertTrue(matches({"user.name": ["bob", "eve"]}, user="eve"))
        self.assertFalse(matches({"user.name": {"not": "bob"}}, user="bob"))
        self.assertTrue(matches({"user.name": {"not": ["bob"]}}, user="eve"))
        self.assertTrue(matches({"logon_type": 10}, logon_type=10))

        both = {"user.name": "bob", "event.outcome": "success"}
        self.assertFalse(matches(both, user="bob"))


class InvalidRuleTests(RuleTestCase):

    def test_missing_and_unknown_keys(self):

        self.assertProblem("severity: missing", drop=["severity"])
        self.assertProblem("did you mean 'threshold'?", treshold=5)
        self.assertProblem("type: missing", drop=["type"])
        self.assertProblem("unknown key", within="5m")
        self.assertProblem("first.at_least: missing", SEQUENCE, first={"match": {"event.outcome": "failure"}})
        self.assertProblem("first: must have", SEQUENCE, first=3)

    def test_conditions_that_could_never_match(self):

        self.assertProblem("did you mean 'failure'?", match={"event.outcome": "failed"})
        self.assertProblem("did you mean 'source.ip'?", match={"source_ip": "x"})
        self.assertProblem("whole number", match={"logon_type": "10"})
        self.assertProblem("try quotes", match={"user.name": 123})
        self.assertProblem("only operator", match={"user.name": {"contains": "a"}})
        self.assertProblem("at least one condition", match={})
        self.assertProblem("no values", match={"user.name": []})

    def test_values(self):

        self.assertProblem("'severe' is not valid", severity="severe")
        self.assertProblem("T1110.001", technique="1110")
        self.assertProblem("30s, 5m, 24h or 7d", gap=60)
        self.assertProblem("30s, 5m, 24h or 7d", gap="0m")
        self.assertProblem("30s, 5m, 24h or 7d", gap="99999999999d")
        self.assertProblem("did you mean 'block_ip'?", response=["blockip"])
        self.assertProblem("whole number", threshold=0)
        self.assertProblem("whole number", threshold=True)
        self.assertProblem("true or false", enabled="off course")
        self.assertProblem("list of text", references="a link")
        self.assertProblem("must be text", title=5)

    def test_grouping_and_message(self):

        self.assertProblem("only ever one value", distinct="source.ip")
        self.assertProblem("{user.name} is not available", message="{user.name}")
        self.assertProblem("unmatched", message="{count")
        self.assertProblem("twice", group_by=["source.ip", "source.ip"])

    def test_file_name_must_match_the_id(self):

        self.assertProblem("should be named other.yml", id="other")

    def test_every_problem_is_reported_at_once(self):

        with self.assertRaises(RuleError) as caught:
            build(severity="severe", threshold=-1, technique="x")

        self.assertEqual(len(caught.exception.problems), 3)

    def test_yaml_mistakes(self):

        for text, expected in (
            ("id: a\nid: b\n", "line 2: 'id' is given twice"),
            ("id: [a\n", "line 2"),
            ("- a\n", "must contain one rule"),
            ("", "must contain one rule"),
            ("1: a\n", "is not text"),
            ("id: !!python/object/apply:os.getcwd []\n", "line 1"),
        ):
            with self.subTest(text), self.assertRaises(RuleError) as caught:
                parse_rule(text, "a.yml")

            self.assertIn(expected, str(caught.exception))


class LoadingTests(RuleTestCase):

    def test_one_bad_file_means_no_rules_and_all_problems(self):

        with tempfile.TemporaryDirectory() as tmp:

            for name, changes in (
                ("a-rule", {}),
                ("b-rule", {"id": "b-rule", "severity": "x"}),
                ("c-rule", {"id": "c-rule", "threshold": 0}),
            ):
                Path(tmp, f"{name}.yml").write_text(
                    yaml.safe_dump({**THRESHOLD, **changes})
                )

            with self.assertRaises(RuleError) as caught:
                loader.load_files(loader.rule_files(Path(tmp)))

        self.assertEqual(len(caught.exception.problems), 2)

    def test_duplicate_and_missing_files(self):

        path = loader.BUILTIN_DIR / "linux-sudo-failure.yml"

        with self.assertRaisesRegex(RuleError, "another file"):
            loader.load_files([path, path])

        with self.assertRaisesRegex(RuleError, "could not be read"):
            loader.load_files([Path("absent.yml")])


if __name__ == "__main__":
    unittest.main()
