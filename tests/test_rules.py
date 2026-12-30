"""Tests for the rule format and loader (Stage 4, pass 4a)."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from homesoc.common.config import DEFAULTS
from homesoc.detect import rules as python_rules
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

    def test_same_rules_as_the_python_detectors(self):
        """Until 4b switches over, the two definitions must not drift."""

        rules = {rule.rule_id: rule for rule in loader.load_builtin()}

        self.assertEqual(
            set(rules), {rule.rule_id for rule in python_rules.ALL_RULES}
        )

        for old in python_rules.ALL_RULES:

            new = rules[old.rule_id]

            self.assertEqual(new.severity, old.severity)
            self.assertEqual(new.technique, old.technique)
            self.assertEqual(new.title, old.reason)

        linux = DEFAULTS["detection"]["linux"]
        windows = DEFAULTS["detection"]["windows"]

        expected = {
            "linux-failed-logins": linux["failed_login_threshold"],
            "linux-brute-force-source": linux["bruteforce_per_ip_threshold"],
            "linux-sudo-failure": 1,
            "windows-failed-logons": windows["failed_login_threshold"],
            "windows-failed-logons-account": windows[
                "failed_per_account_threshold"
            ],
            "correlated-failures-then-success": DEFAULTS["correlation"][
                "min_failures"
            ],
        }

        self.assertEqual(
            {rule_id: rule.threshold for rule_id, rule in rules.items()},
            expected,
        )

        gap = timedelta(minutes=DEFAULTS["detection"]["burst_gap_minutes"])
        window = timedelta(minutes=DEFAULTS["correlation"]["window_minutes"])

        self.assertEqual(
            {rule.gap or rule.within for rule in rules.values()}, {gap, window}
        )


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
        self.assertProblem("too long", gap="99999999999d")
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
