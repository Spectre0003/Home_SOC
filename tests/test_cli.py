"""Tests for the command line, Linux collection and configuration (Stage 5)."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml
from test_parsers import FIXTURES

from homesoc.cli import main
from homesoc.collect import CollectionError
from homesoc.collect import linux as linux_collector
from homesoc.common.config import DEFAULTS, Config, ConfigError
from homesoc.common.log import reset_logging


class CommandTestCase(unittest.TestCase):

    def setUp(self):

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.home = Path(tmp.name)
        self.path = self.home / "config.yaml"

        self.addCleanup(reset_logging)

        self.configure()

    def configure(self, **settings):

        data = {
            "paths": {"home": str(self.home)},
            "collection": {
                "linux": {
                    "auth_log": str(FIXTURES / "linux_attacks.log"),
                    # The sample is as old as this copy of the repository.
                    "max_quiet_hours": None,
                }
            },
            # The sample attacks will be older than 90 days one day.
            "retention": {"automatic": False},
            **settings,
        }

        self.path.write_text(yaml.safe_dump(data), encoding="utf-8")

    def homesoc(self, *args, code=0):
        """Run a command; return everything it printed."""

        output = io.StringIO()

        # Set up once per process otherwise, for the first output given.

        reset_logging()

        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):

            try:
                result = main(["-c", str(self.path), *args])

            except SystemExit as stop:   # argparse
                result = stop.code

        self.assertEqual(result, code, output.getvalue())

        return output.getvalue()


class CommandTests(CommandTestCase):

    def test_run_and_look_at_the_result(self):

        self.assertIn("Pipeline complete", self.homesoc("run"))
        self.assertIn("0 new", self.homesoc("run"))

        self.assertTrue((self.home / "dashboard.html").exists())

        alerts = self.homesoc("alerts", "--limit", "2")
        self.assertIn("2 of 7 alert(s)", alerts)
        self.assertIn("linux-slow-brute-force", alerts)

        summary = self.homesoc("summary")
        self.assertIn("Total alerts: 7", summary)
        self.assertNotIn("external", summary)

        self.assertIn("1 alert(s), last activity", self.homesoc("rules", "list"))

    def test_each_stage_alone(self):

        for stage in ("collect", "ingest", "analyze", "health", "incidents", "respond", "dashboard"):
            with self.subTest(stage):
                self.homesoc(stage)

        self.assertIn("Nothing new", self.homesoc("ingest"))
        self.assertIn("1 rule(s) run", self.homesoc("analyze", "--platform", "any"))

    def test_before_the_first_run(self):

        self.assertIn("No alerts", self.homesoc("alerts"))
        self.assertIn("No alerts", self.homesoc("summary"))

    def test_database_commands(self):

        self.assertIn("does not exist yet", self.homesoc("db", "status"))
        self.homesoc("db", "stats", code=1)
        self.homesoc("db", "migrate")
        self.assertIn("up to date", self.homesoc("db", "migrate"))
        self.assertIn("applied", self.homesoc("db", "status"))
        self.assertIn("Schema version", self.homesoc("db", "stats"))
        self.assertIn("backups", self.homesoc("db", "backup"))
        self.assertIn("Would delete", self.homesoc("db", "prune", "--dry-run"))
        self.assertIn("Deleted", self.homesoc("db", "prune"))

    def test_config(self):

        self.assertIn(str(self.home), self.homesoc("config"))
        self.homesoc("config", "--check")

        self.configure(rules={"overrides": {"nope": {}}}, typo=1)
        output = self.homesoc("config", "--check", code=1)

        self.assertIn("no such rule", output)
        self.assertIn("typo", output)

    def test_rules_check(self):

        self.assertIn("valid", self.homesoc("rules", "check"))

        bad = self.home / "bad.yml"
        bad.write_text("type: threshold\n")

        self.assertIn("severity: missing", self.homesoc("rules", "check", str(bad), code=1))

    def test_coverage(self):

        self.assertIn("5 ATT&CK technique(s)", self.homesoc("coverage"))

        path = self.home / "layer.json"
        self.homesoc("coverage", "--layer", str(path))

        self.assertIn('"T1110.001"', path.read_text())

    def test_incident_commands(self):

        self.assertIn("No matching", self.homesoc("incident", "list"))
        self.homesoc("run")

        listed = self.homesoc("incident", "list")
        self.assertIn("3 incident(s)", listed)
        self.assertIn("3 alert(s), open", listed)

        self.assertIn("1 incident(s)", self.homesoc("incident", "list", "--min-risk", "80"))
        self.assertIn("No matching", self.homesoc("incident", "list", "--status", "closed"))

        self.assertIn("Events", self.homesoc("incident", "show", "INC-00001"))
        self.assertIn("No incident", self.homesoc("incident", "show", "INC-99", code=1))

        self.assertIn("investigating", self.homesoc("incident", "start", "1"))
        self.homesoc("incident", "note", "1", "--note", "looking")
        self.homesoc("incident", "close", "1", "2", "--as", "test", "--note", "Hydra")
        self.assertIn("already closed", self.homesoc("incident", "close", "1", "--as", "test", "--note", "x", code=1))
        self.assertIn("2 incident(s)", self.homesoc("incident", "list", "--status", "closed"))
        self.homesoc("incident", "reopen", "1", "--note", "not sure")
        self.homesoc("incident", "close", "1", "--note", "no resolution", code=2)

    def test_mute_commands(self):

        def add(*args, code=0):
            return self.homesoc("mute", "add", *args, code=code)

        self.assertIn("Nothing is muted", self.homesoc("mute", "list"))

        for args, expected in (
            (["--for", "2h"], "Say what to mute"),
            (["--source", "1.2.3", "--for", "2h"], "not an address"),
            (["--rule", "nope", "--for", "2h"], "No rule"),
            (["--account", "bob", "--for", "2"], "should look like"),
            (["--account", "bob", "--for", "31d"], "at most 30 days"),
        ):
            self.assertIn(expected, add(*args, "--reason", "x", code=2))

        add("--account", "bob", "--for", "2h", code=2)
        self.assertIn("empty", add("--account", "bob", "--for", "2h", "--reason", " ", code=2))

        self.assertIn("Mute #1", add("--source", "192.0.2.1", "--account", "bob", "--for", "2h", "--reason", "testing"))

        self.assertIn("192.0.2.1, account bob", self.homesoc("mute", "list"))
        self.homesoc("dashboard")
        self.assertIn("Muted now", (self.home / "dashboard.html").read_text())

        self.homesoc("mute", "end", "1")
        self.homesoc("mute", "end", "1", code=1)
        self.assertIn("Nothing is muted", self.homesoc("mute", "list"))
        self.assertIn("testing", self.homesoc("mute", "list", "--all"))

    def test_usage_errors(self):

        self.homesoc(code=2)
        self.homesoc("nonsense", code=2)
        self.homesoc("-v", "run", "-q", code=2)
        self.homesoc("correlate", code=2)

        self.path.write_text("retention: {events_days: 0}")
        self.assertIn("at least 1", self.homesoc("run", code=2))

    def test_verbose_and_quiet(self):

        self.assertEqual(self.homesoc("collect", "-q"), "")
        self.assertIn("finding(s)", self.homesoc("-v", "analyze"))

    def test_an_unreachable_source_does_not_fail_the_run(self):

        # A source that can't be collected is reported via health, not by
        # failing the whole run -- otherwise the service is red whenever the
        # Windows box is off. A genuine stage error still fails the run
        # (see test_continuous.RunTests.test_broken_stage_does_not_stop_the_rest).
        self.configure(collection={"linux": {"auth_log": "/nonexistent"}})

        output = self.homesoc("run")

        self.assertIn("Could not collect", output)
        self.assertIn("Pipeline complete", output)


class CollectTests(CommandTestCase):

    def config(self):

        config = Config.load(self.path)
        config.ensure_directories()

        return config

    def test_copy_is_complete(self):

        (copied,) = linux_collector.collect(self.config())

        self.assertRegex(copied.name, r"^auth_\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d\.log$")
        self.assertEqual(
            copied.read_bytes(), (FIXTURES / "linux_attacks.log").read_bytes()
        )

    def test_failed_copy_is_not_a_success(self):

        for error in (PermissionError(), OSError("disk full")):
            with mock.patch.object(Path, "read_bytes", side_effect=error), self.assertRaises(
                CollectionError
            ):
                linux_collector.collect(self.config())

    def test_log_that_stopped_growing(self):

        log = self.home / "auth.log"
        log.write_text("x\n")

        def collect(**limit):
            self.configure(
                collection={
                    "linux": {"auth_log": str(log), **limit}
                }
            )
            return linux_collector.collect(self.config())

        self.assertEqual(len(collect()), 1)

        old = time.time() - 30 * 3600
        os.utime(log, (old, old))

        with self.assertRaisesRegex(CollectionError, "for 30 hours"):
            collect()

        self.assertEqual(collect(max_quiet_hours=None), [])


class ConfigTests(CommandTestCase):

    def test_invalid_settings(self):

        for settings, expected in (
            ({"retention": {"events_days": "90"}}, "must be an integer"),
            ({"incidents": {"gap_minutes": 0}}, "at least 1"),
            ({"collection": {"windows": {"winrm_port": 70000}}}, "valid port"),
            ({"collection": {"windows": {"auth": "x"}}}, "Unknown"),
            ({"collection": {"windows": {"use_ssl": "yes"}}}, "true or false"),
            ({"collection": {"windows": {"event_ids": []}}}, "non-empty"),
            ({"collection": {"windows": {"event_ids": ["4624"]}}}, "integers"),
            ({"logging": {"level": "LOUD"}}, "Unknown logging.level"),
            ({"rules": {"directory": 5}}, "path or null"),
            ({"schedule": {"every_minutes": 7}}, "divide an hour"),
            ({"schedule": {"every_minutes": 60}}, "divide an hour"),
            ({"retention": {"automatic": "no"}}, "true or false"),
            ({"web": {"port": 70000}}, "valid port"),
            ({"web": {"host": 5}}, "must be text"),
            ({"rules": {"overrides": []}}, "set of rule IDs"),
            ({"paths": {"home": 5}}, "must be a string"),
            ({"paths": {"home": "{logs}"}}, "Circular"),
        ):
            with self.subTest(settings):

                self.path.write_text(yaml.safe_dump(settings))

                with self.assertRaisesRegex(ConfigError, expected):
                    Config.load(self.path)

    def test_unusable_files(self):

        for text in ("a: [", "- a list"):

            self.path.write_text(text)

            with self.assertRaises(ConfigError):
                Config.load(self.path)

        with self.assertRaisesRegex(ConfigError, "not found"):
            Config.load(self.home / "absent.yaml")

    def test_password_comes_from_the_environment_first(self):

        self.path.write_text("collection: {windows: {password: file}}")
        config = Config.load(self.path)

        with mock.patch.dict("os.environ", {"HOMESOC_WINRM_PASSWORD": "env"}):
            self.assertEqual(config.windows_winrm_password, "env")

        with mock.patch.dict("os.environ", clear=True):
            self.assertEqual(config.windows_winrm_password, "file")

    def test_example_file_is_the_defaults(self):

        example = Path(__file__).parent.parent / "config.example.yaml"

        config = Config.load(example)

        self.assertEqual((config.unknown_keys, config.notices), ([], []))
        self.assertEqual(config.as_dict(), DEFAULTS)


if __name__ == "__main__":
    unittest.main()
