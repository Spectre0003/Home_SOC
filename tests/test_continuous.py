"""Tests for running unattended: reading on, the lock, and the timer (Stage 8)."""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from unittest import mock

from test_cli import CommandTestCase
from test_ingest import PipelineTestCase

from homesoc import retention, schedule
from homesoc.collect import files, linux
from homesoc.common.config import DEFAULTS, Config, _deep_merge
from homesoc.common.lock import AlreadyRunning, only_run
from homesoc.db import open_database


class ReadingTests(PipelineTestCase):

    def setUp(self):

        super().setUp()

        self.log = self.config.home / "auth.log"
        self.log.touch()
        self.config._data["collection"]["linux"]["auth_log"] = str(self.log)

        self.next = 0

    def add(self, count=1, log=None):
        """Append numbered lines; longer than the part that is recognised."""

        with open(log or self.log, "a") as file:
            for _ in range(count):
                self.next += 1
                file.write(f"line {self.next} {'x' * 300}\n")

    def collect(self):
        """The numbers of the lines collected now."""

        found = linux.collect(self.config)

        text = "".join(path.read_text() for path in found)

        self.assertTrue(text == "" or text.endswith("\n"))

        return [int(line.split()[1]) for line in text.splitlines()]

    def rotate(self):
        """What logrotate does, with delaycompress as on Ubuntu."""

        first, second = (self.log.with_name(f"auth.log.{n}") for n in (1, 2))

        if first.exists():
            with gzip.open(f"{second}.gz", "wb") as file:
                file.write(first.read_bytes())
            first.unlink()

        self.log.rename(first)
        self.log.touch()

    def test_every_line_exactly_once(self):

        self.assertEqual(self.collect(), [])

        self.add(3)
        self.assertEqual(self.collect(), [1, 2, 3])
        self.assertEqual(self.collect(), [])

        self.add()
        self.assertEqual(self.collect(), [4])

        self.assertEqual(len(list(self.config.log_dir.glob("auth_*.log"))), 2)

    def test_line_still_being_written(self):

        self.add()

        with open(self.log, "a") as file:
            file.write("line 2 unfin")

        self.assertEqual(self.collect(), [1])

        with open(self.log, "a") as file:
            file.write("ished\n")

        self.assertEqual(self.collect(), [2])

    def test_rotation(self):

        self.add(2)
        self.collect()

        self.add()
        self.rotate()
        self.assertEqual(self.collect(), [3])   # the new log is still empty

        self.add()
        self.assertIn(4, self.collect())
        self.assertEqual(self.collect(), [])

        self.add()
        self.rotate()
        self.add()
        self.assertEqual(self.collect(), [5, 6])

    def test_copied_and_emptied_instead_of_renamed(self):

        self.add(2)
        self.collect()
        self.add()

        shutil.copy(self.log, f"{self.log}.1")
        os.truncate(self.log, 0)
        self.add()

        self.assertEqual(self.collect(), [3, 4])

    def test_rotated_more_than_once_says_so(self):

        self.add()
        self.collect()

        for _ in range(3):
            self.add()
            self.rotate()

        self.add()

        with self.assertLogs("homesoc", "WARNING") as logs:
            self.assertEqual(self.collect(), [4, 5])

        self.assertIn("may be missing", logs.output[0])

    @unittest.skipUnless(shutil.which("logrotate"), "needs logrotate")
    def test_the_real_logrotate(self):

        settings = self.config.home / "rotate.conf"
        settings.write_text(
            f"{self.log} {{\n rotate 4\n missingok\n compress\n delaycompress\n create\n}}\n"
        )
        settings.chmod(0o600)
        self.config.home.chmod(0o700)

        seen = []

        for _ in range(4):

            self.add(2)
            seen += self.collect()
            self.add(2)

            subprocess.run(
                ["logrotate", "-f", "-s", self.config.home / "state", settings],
                check=True, capture_output=True,
            )

        self.add()
        seen += self.collect()

        self.assertEqual(sorted(set(seen)), list(range(1, self.next + 1)))

    def test_two_files_in_one_second(self):

        one = files.store(self.config, "auth", b"1\n")
        two = files.store(self.config, "auth", b"2\n")

        self.assertEqual((one.read_bytes(), two.read_bytes()), (b"1\n", b"2\n"))
        self.assertEqual(one.stat().st_mode & 0o777, 0o600)


class RetentionTests(PipelineTestCase):

    def test_once_a_day(self):

        now = datetime(2026, 12, 1, tzinfo=timezone.utc)

        self.write("auth_2026-11-04_12-00-00.log", ["x"])
        self.ingest()

        def prune(hours):
            return retention.prune_daily(self.config, now + timedelta(hours=hours))

        self.assertEqual(prune(0).files, 1)
        self.assertIsNone(prune(23))
        self.assertIsNotNone(prune(24))

        with closing(open_database(self.config)) as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM collected_files").fetchone()[0], 0
            )


class RunTests(CommandTestCase):

    def test_one_at_a_time(self):

        config = Config.load(self.path)

        with only_run(config):

            with self.assertRaises(AlreadyRunning), only_run(config):
                pass

            self.assertIn("Another run", self.homesoc("run", code=1))

        self.homesoc("run")

    def test_broken_stage_does_not_stop_the_rest(self):

        with mock.patch("homesoc.report.dashboard.generate", side_effect=RuntimeError("x")):
            output = self.homesoc("run", code=1)

        self.assertIn("Unhandled error in 'dashboard'", output)
        self.assertIn("=== notify ===", output)

    def test_automatic_deletion(self):

        self.assertIn("deletion is off", self.homesoc("run"))

        self.configure(retention={"events_days": 1})
        self.assertRegex(self.homesoc("run"), r"Deleted \d+ old event")
        self.assertIn("less than a day ago", self.homesoc("run"))

    def test_old_journal_setting(self):

        text = self.path.read_text().replace(
            "  linux:\n", "  linux:\n    collect_journal: true\n"
        )
        self.path.write_text(text)

        output = self.homesoc("summary")
        self.assertIn("collect_journal is no longer used", output)
        self.assertNotIn("Unrecognised", output)


class ScheduleTests(CommandTestCase):

    def test_show(self):

        output = self.homesoc("schedule", "show")

        self.assertIn(f'--config" "{self.path.resolve()}" "run"', output)
        self.assertIn("OnCalendar=*:0/5", output)

        # The web service runs the dashboard, read-only: no writable paths.
        self.assertIn('"web"', output)
        self.assertIn("homesoc-web.service", output)
        web = output.split("homesoc-web.service", 1)[1]
        self.assertIn("ProtectHome=read-only", web)
        # The database directory is writable (SQLite needs it for WAL),
        # and nothing else is.
        self.assertIn("ReadWritePaths=", web)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd")
    def test_systemd_accepts_the_units(self):

        with tempfile.TemporaryDirectory(prefix="with space 100% $x ") as home:

            config = Config(
                _deep_merge(DEFAULTS, {"paths": {"home": home}}), source=self.path
            )
            config.ensure_directories()

            for name, text in schedule.units(config).items():
                (self.home / name).write_text(text)

            done = subprocess.run(
                ["systemd-analyze", "verify", self.home / schedule.SERVICE,
                 self.home / schedule.TIMER, self.home / schedule.WEB_SERVICE],
                capture_output=True, text=True, check=False,
            )

        mine = [line for line in done.stderr.splitlines() if "homesoc" in line]

        self.assertEqual(mine, [])

    def test_install_and_remove(self):

        commands = []

        def run(command, **_):
            commands.append([str(part) for part in command])
            return subprocess.CompletedProcess(command, 0)

        with mock.patch("shutil.which", return_value="/bin/systemctl"), mock.patch(
            "subprocess.run", side_effect=run
        ), mock.patch("os.geteuid", return_value=1000):

            self.assertIn("every 5 minute", self.homesoc("schedule", "install"))

            self.assertTrue(all(command[0] == "sudo" for command in commands))
            self.assertIn(["sudo", "systemctl", "restart", "homesoc.timer"], commands)
            self.assertIn(["sudo", "systemctl", "restart", "homesoc-web.service"], commands)

            self.homesoc("schedule", "status")
            self.homesoc("schedule", "remove")

        self.assertIn("rm", commands[-2])

    def test_problems_are_explained(self):

        with mock.patch("shutil.which", return_value=None):
            for action in ("install", "status"):
                self.assertIn("needs systemd", self.homesoc("schedule", action, code=1))

        with mock.patch("shutil.which", return_value="x"):

            with mock.patch("os.geteuid", return_value=0):
                self.assertIn("without sudo", self.homesoc("schedule", "install", code=1))

            with mock.patch("os.geteuid", return_value=1), mock.patch(
                "subprocess.run", side_effect=FileNotFoundError
            ):
                self.assertIn("Failed: sudo", self.homesoc("schedule", "install", code=1))

            with mock.patch(
                "subprocess.run", return_value=subprocess.CompletedProcess([], 3)
            ):
                self.assertIn("Not running", self.homesoc("schedule", "status", code=1))


if __name__ == "__main__":
    unittest.main()
