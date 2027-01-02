"""Tests for the replay harness and the shipped detection scenarios (Stage 10)."""

from __future__ import annotations

import unittest
from pathlib import Path

from homesoc import replay

SCENARIOS = Path(__file__).parent / "scenarios"


class ScenarioRegressionTests(unittest.TestCase):
    """Every shipped scenario must still detect what it claims to."""

    def test_every_scenario_passes(self):

        directories = replay.discover(SCENARIOS)

        self.assertGreaterEqual(len(directories), 5)

        for directory in directories:

            with self.subTest(scenario=directory.name):

                result = replay.run(replay.load_scenario(directory))

                failed = [check.detail for check in result.checks if not check.ok]
                self.assertTrue(result.ok, f"{directory.name}: {failed}")
                self.assertTrue(result.checks)   # a scenario with no checks is pointless


class LoadingTests(unittest.TestCase):

    def make(self, body, *, logs=("auth_2026-11-04_12-00-00.log",)):

        import tempfile

        directory = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, directory, ignore_errors=True)

        (directory / "expected.yaml").write_text(body, encoding="utf-8")

        for name in logs:
            (directory / name).write_text("x\n", encoding="utf-8")

        return directory

    def test_missing_file(self):

        import tempfile

        empty = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, empty, ignore_errors=True)

        with self.assertRaisesRegex(replay.ScenarioError, "No expected.yaml"):
            replay.load_scenario(empty)

    def test_unknown_key(self):

        directory = self.make("expect: []\nwat: 1\n")

        with self.assertRaisesRegex(replay.ScenarioError, "unknown key"):
            replay.load_scenario(directory)

    def test_no_logs(self):

        directory = self.make("expect: []\n", logs=())

        with self.assertRaisesRegex(replay.ScenarioError, "no .log files"):
            replay.load_scenario(directory)

    def test_a_bare_rule_string_is_accepted(self):

        directory = self.make("expect:\n  - linux-failed-logins\n")

        scenario = replay.load_scenario(directory)

        self.assertEqual(scenario.expect[0].rule, "linux-failed-logins")


class FailureReportingTests(unittest.TestCase):

    def test_a_missing_detection_fails_the_scenario(self):
        """Point a scenario's corpus at benign logs but expect an alert."""

        scenario = replay.load_scenario(SCENARIOS / "normal_activity")

        # Replace its expectation with one that cannot be met by benign logs.
        scenario.expect = [replay.Expect(rule="linux-brute-force-source")]
        scenario.no_other_alerts = False

        result = replay.run(scenario)

        self.assertFalse(result.ok)
        self.assertTrue(any("NOT fired" in check.detail for check in result.checks))


class CommandTests(unittest.TestCase):

    def setUp(self):
        from homesoc.common.log import reset_logging
        self.addCleanup(reset_logging)
        reset_logging()

    def run_cli(self, *args):
        import contextlib
        import io

        from homesoc.cli import main
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(["replay", *args])
        return code, out.getvalue()

    def test_passes_on_the_shipped_scenarios(self):
        code, output = self.run_cli(str(SCENARIOS))
        self.assertEqual(code, 0, output)
        self.assertIn("PASS  ssh_bruteforce", output)

    def test_usage_error_on_a_bad_path(self):
        code, _ = self.run_cli("/no/such/scenarios")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
