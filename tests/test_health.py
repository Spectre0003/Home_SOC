"""Tests for noticing that logs are not being collected (Stage 8)."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from test_cli import CommandTestCase
from test_ingest import HOST, PipelineTestCase, win
from test_notify import NotifyTestCase

from homesoc import notify
from homesoc.collect import CollectionError, linux, runner, windows
from homesoc.common.config import Config
from homesoc.db import health, open_database, state
from homesoc.db.health import Source
from homesoc.notify import discord

WINDOWS = Source("windows", HOST)
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


def later(minutes):
    return T0 + timedelta(minutes=minutes)


class RecordTests(PipelineTestCase):

    def setUp(self):

        super().setUp()

        self.conn = open_database(self.config)
        self.addCleanup(self.conn.close)

    def fail(self, minutes, problem="down"):
        health.record_failure(self.conn, WINDOWS, problem, later(minutes))

    def work(self, minutes):
        health.record_success(self.conn, WINDOWS, later(minutes))

    def pending(self, minutes):
        return health.pending(self.conn, [WINDOWS], timedelta(minutes=30), later(minutes))

    def test_short_failure_is_not_worth_a_message(self):

        self.fail(0)
        self.assertEqual(self.pending(29), [])

        self.work(29)
        self.assertEqual(self.pending(60), [])
        self.assertEqual(health.failing(self.conn, [WINDOWS]), [])

    def test_told_once_and_once_when_it_is_over(self):

        self.fail(0)
        self.fail(40, "still down")

        (row,) = self.pending(40)
        self.assertEqual(row["problem"], "still down")
        self.assertIn("12:00", row["failing_since"])

        health.mark_told(self.conn, [row])
        self.fail(300)
        self.assertEqual(self.pending(300), [])

        self.work(310)
        self.work(320)

        (row,) = self.pending(320)
        self.assertIn("17:10", row["recovered_at"])

        health.mark_told(self.conn, [row])
        self.assertEqual(self.pending(900), [])

        self.fail(1000)
        self.assertEqual(len(self.pending(1030)), 1)

    def test_failing_again_before_the_good_news_was_sent(self):

        self.fail(0)
        health.mark_told(self.conn, self.pending(30))

        self.work(40)
        good_news = self.pending(40)

        self.fail(41)
        health.mark_told(self.conn, good_news)

        self.assertEqual(len(health.failing(self.conn, [WINDOWS])), 1)
        self.assertEqual(self.pending(99), [])

    def test_source_no_longer_configured_is_ignored(self):

        self.fail(0)
        self.assertEqual(
            health.pending(self.conn, [Source("windows", "x")], timedelta(0), later(99)), []
        )


class CollectTests(PipelineTestCase):

    def answers(self, *answers):
        """Collect from an endpoint that gives these answers in turn."""

        client = mock.Mock()
        client.execute_ps.side_effect = [
            a if isinstance(a, Exception) else (a, SimpleNamespace(error=["E"]), a is None)
            for a in answers
        ]

        fake = {"pypsrp": mock.Mock(), "pypsrp.client": mock.Mock(Client=lambda **_: client)}

        with mock.patch.dict("sys.modules", fake):
            return windows.collect(self.config)

    def test_every_failure_is_an_error_and_keeps_the_position(self):

        self.answers("7", win(7))

        for answers, expected in (
            ([TimeoutError("timed out")], "timed out"),
            (["8", ConnectionError("gone")], "gone"),
            (["8", None], "reported: E"),
            (["HOMESOC-ERROR:Attempted an unauthor\r\nized operation."], "Log Readers"),
            (["8", "\n HOMESOC-ERROR:no such log"], "no such log"),
            (["8", "\x1e"], "without any events"),
            (["8", "<Event/>"], "without record IDs"),
        ):
            with self.subTest(expected):

                with self.assertRaisesRegex(CollectionError, expected):
                    self.answers(*answers)

                with closing(open_database(self.config)) as conn:
                    self.assertEqual(state.get_watermark(conn, *WINDOWS), 7)

        self.assertEqual(self.answers("8", ""), [])

    def test_no_password(self):

        self.config._data["collection"]["windows"]["password"] = None

        with mock.patch.dict("os.environ", clear=True), self.assertRaisesRegex(
            CollectionError, "HOMESOC_WINRM_PASSWORD"
        ):
            windows.collect(self.config)

    def test_one_source_failing_does_not_stop_the_other(self):

        with mock.patch.object(
            linux, "collect", side_effect=CollectionError("no\nlog")
        ), mock.patch.object(windows, "collect", return_value=["file"]):
            result = runner.collect_all(self.config)

        self.assertEqual(result, (["file"], ["this server"]))

        with closing(open_database(self.config)) as conn:
            (row,) = health.failing(conn, runner.sources(self.config))

        self.assertEqual(row["problem"], "no log")


class MessageTests(NotifyTestCase):

    def record(self, function, *args):

        with closing(open_database(self.config)) as conn:
            function(conn, WINDOWS, *args)

    def test_failure_and_recovery_are_sent(self):

        self.record(health.record_failure, "no `@everyone` route", T0)

        self.assertEqual(notify.send_pending(self.config), [f"collecting from {HOST}"])
        self.assertEqual(notify.send_pending(self.config), [])

        self.record(health.record_success)
        self.assertEqual(len(notify.send_pending(self.config)), 1)
        self.assertEqual(notify.send_pending(self.config), [])

        failed, works = (message["content"] for message in self.sent)

        self.assertIn(f"Not collecting from `{HOST}`", failed)
        self.assertIn(f"<t:{int(T0.timestamp())}:f>", failed)
        self.assertIn("`no '@everyone' route`", failed)
        self.assertIn("works again", works)

    def test_together_with_an_incident(self):

        self.record(health.record_failure, "x" * 500, T0)

        self.assertEqual(len(self.attack()), 2)

        (message,) = self.sent
        self.assertIn("Not collecting", message["content"])
        self.assertIn("1 incident to", message["content"])
        self.assertEqual(len(message["embeds"]), 1)

    def test_not_marked_if_it_was_not_delivered(self):

        self.record(health.record_failure, "down", T0)
        self.post.side_effect = discord.NotifyError("down")

        with self.assertRaises(discord.NotifyError):
            notify.send_pending(self.config)

        self.post.side_effect = None
        self.assertEqual(len(notify.send_pending(self.config)), 1)


class HealthCommandTests(CommandTestCase):

    def test_broken_rule_is_noticed(self):

        rules = self.home / "rules"
        rules.mkdir()
        (rules / "mine.yml").write_text("id: mine")

        url = "https://discord.com/api/webhooks/1/secret"

        def use(directory):
            self.configure(
                rules={"directory": directory}, notify={"discord": {"webhook_url": url}}
            )

        use(str(rules))

        with mock.patch.object(discord, "post") as post:

            # The last stage still runs, and has something to say once it
            # has gone on for long enough.

            self.homesoc("run", code=1)
            self.assertEqual(post.call_count, 0)
            self.assertIn("Detection: FAILING", self.homesoc("health", code=1))

            with closing(open_database(Config.load(self.path))) as conn:
                conn.execute(
                    "UPDATE collector_health SET failing_since = ? "
                    "WHERE collector = 'detection'",
                    ("2026-12-01T00:00:00.000000Z",),
                )

            self.homesoc("run", code=1)
            self.assertIn("Detection is not working", str(post.call_args))

            use(None)
            self.homesoc("run")
            self.assertIn("Detection works again", str(post.call_args))

    def test_health(self):

        self.assertIn("not tried yet", self.homesoc("health", code=1))

        self.homesoc("run")
        output = self.homesoc("health")
        self.assertIn("this server (linux): ok", output)
        self.assertIn("newest event    2026-", output)

        self.configure(
            collection={"linux": {"auth_log": "/gone<b>"}}
        )
        self.homesoc("run")   # an unreachable source no longer fails the run

        self.assertIn("FAILING", self.homesoc("health", code=1))

        page = (self.home / "dashboard.html").read_text()
        self.assertIn("Not collecting from this server", page)
        self.assertIn("/gone&lt;b&gt;", page)


# =============================================
# THE POWERSHELL ITSELF
# =============================================

# Stands in for the real command, which only exists on Windows. The error
# IDs are those of the real one.

GET_WINEVENT = """
function Get-WinEvent {
    [CmdletBinding()]
    param($LogName, $FilterXPath, [int]$MaxEvents, [switch]$Oldest)
    function New-Event($id) {
        $e = [pscustomobject]@{ RecordId = $id }
        $e | Add-Member ScriptMethod ToXml { "<Event><R>$($this.RecordId)</R></Event>" } -PassThru
    }
    switch ('__CASE__') {
        'events' { New-Event 9; New-Event 8 }
        'some'   { New-Event 9; $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new(
                     [Exception]::new('no description'), 'Description', 'NotSpecified', $null)) }
        'none'   { $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new(
                     [Exception]::new('No events were found'), 'NoMatchingEventsFound', 'ObjectNotFound', $null)) }
        'denied' { $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new(
                     [UnauthorizedAccessException]::new('unauthorized operation'), 'LogInfoUnavailable', 'NotSpecified', $null)) }
        'thrown' { $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
                     [Exception]::new('broken filter'), 'Filter', 'NotSpecified', $null)) }
    }
}
"""


@unittest.skipUnless(shutil.which("pwsh"), "needs PowerShell")
class PowerShellTests(unittest.TestCase):

    def run_script(self, case, script):

        done = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", "-"],
            input=GET_WINEVENT.replace("__CASE__", case) + "\n& {\n" + script + "\n}\n\n",
            capture_output=True, text=True, timeout=120,
        )

        self.assertEqual(done.stderr, "")

        return done.stdout.strip()

    def test_every_outcome_can_be_told_apart(self):

        fetch = windows.build_fetch_script(windows.build_xpath([4624], 5), 10, True)
        head = windows.build_head_script()

        for case, head_expected, fetch_expected in (
            ("events", "9", "<Event><R>8</R></Event>\x1e<Event><R>9</R></Event>"),
            ("some", "9", "<Event><R>9</R></Event>"),
            ("none", "0", ""),
            ("denied", "HOMESOC-ERROR:unauthorized operation", None),
            ("thrown", "HOMESOC-ERROR:broken filter", None),
        ):
            with self.subTest(case):

                if case != "events":   # the stand-in ignores -MaxEvents
                    self.assertEqual(self.run_script(case, head), head_expected)

                self.assertEqual(
                    self.run_script(case, fetch),
                    head_expected if fetch_expected is None else fetch_expected,
                )


if __name__ == "__main__":
    unittest.main()
