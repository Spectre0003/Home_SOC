"""Tests for event ingest and collector state (Stage 3, pass 3b)."""

from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from homesoc import ingest
from homesoc.collect import windows as windows_collector
from homesoc.common.config import DEFAULTS, Config, _deep_merge
from homesoc.db import events as event_store
from homesoc.db import open_database, state
from homesoc.detect import correlate
from homesoc.detect import linux as linux_detector
from homesoc.detect import windows as windows_detector


NS = "http://schemas.microsoft.com/win/2004/08/events/event"

HOST = "192.0.2.10"


def failed(second, ip="198.51.100.7", user="admin"):
    return (
        f"2026-11-04T10:00:{second:02d}.000000+00:00 soc sshd[{100 + second}]:"
        f" Failed password for {user} from {ip} port 4{second:04d} ssh2"
    )


def accepted(second, ip="198.51.100.7", user="admin"):
    return (
        f"2026-11-04T10:00:{second:02d}.000000+00:00 soc sshd[{100 + second}]:"
        f" Accepted password for {user} from {ip} port 4{second:04d} ssh2"
    )


SUDO = (
    "2026-11-04T10:01:00.000000+00:00 soc sudo:  alice : TTY=pts/0 ; "
    "PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
)


def win(record, event_id=4625, user="bob", minute=0):
    return (
        f"<Event xmlns='{NS}'><System><EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='2026-11-04T11:{minute:02d}:00.1234567Z'/>"
        f"<EventRecordID>{record}</EventRecordID><Computer>WIN</Computer>"
        f"</System><EventData><Data Name='TargetUserName'>{user}</Data>"
        f"<Data Name='IpAddress'>198.51.100.7</Data>"
        f"<Data Name='LogonType'>3</Data></EventData></Event>"
    )


class PipelineTestCase(unittest.TestCase):

    def setUp(self):

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.config = Config(
            _deep_merge(
                DEFAULTS,
                {
                    "paths": {"home": tmp.name},
                    "collection": {
                        "windows": {"host": HOST, "username": "u", "password": "p"}
                    },
                },
            )
        )
        self.config.ensure_directories()

    def write(self, name, lines, newline=True):

        text = "\n".join(lines) + ("\n" if newline else "")
        (self.config.log_dir / name).write_text(text, encoding="utf-8")

    def ingest(self):

        with closing(open_database(self.config)) as conn:
            return ingest.ingest(self.config, conn)

    def events(self, **filters):

        with closing(open_database(self.config)) as conn:
            return event_store.query_events(conn, **filters)

    def observed(self, kind):

        with closing(open_database(self.config)) as conn:
            return event_store.count_observations(conn, kind)


class IngestTests(PipelineTestCase):

    def test_overlapping_copies_are_stored_once(self):

        lines = [failed(1), failed(2), SUDO]

        self.write("auth_2026-11-04_12-00-00.log", lines)
        self.write("auth_2026-11-04_13-00-00.log", lines + [failed(3)])

        result = self.ingest()

        self.assertEqual((result.files, result.events_new), (2, 3))
        self.assertEqual(self.observed(event_store.OBSERVED_SUDO_COMMAND), 1)

    def test_second_run_reads_nothing(self):

        self.write("auth_2026-11-04_12-00-00.log", [failed(1)])

        self.ingest()

        self.assertEqual(self.ingest(), (0, 0, 0))

    def test_file_that_grew_is_read_again(self):

        self.write("auth_2026-11-04_12-00-00.log", [failed(1)])
        self.ingest()

        self.write("auth_2026-11-04_12-00-00.log", [failed(1), failed(2)])

        self.assertEqual(self.ingest(), (1, 1, 0))

    def test_line_cut_off_mid_copy_is_not_a_second_event(self):

        cut = failed(2)[:-5]

        self.write("auth_2026-11-04_12-00-00.log", [failed(1), cut], newline=False)
        self.write("auth_2026-11-04_13-00-00.log", [failed(1), failed(2)])

        self.ingest()

        self.assertEqual(len(self.events()), 2)

    def test_only_this_pipelines_files_are_read(self):

        self.write("windows_security_2026-11-04.log", [win(1)])
        self.write("auth_old.log", [failed(1)])

        self.assertEqual(self.ingest().files, 0)

    def test_event_survives_the_round_trip(self):

        self.write("windows_2026-11-04_12-00-00.log", [win(1)])
        self.ingest()

        from homesoc.parse.windows import parse_event_xml

        self.assertEqual(self.events(), [parse_event_xml(win(1))])

    def test_failure_partway_leaves_the_file_pending(self):

        self.write("auth_2026-11-04_12-00-00.log", [failed(1)])

        with mock.patch.object(
            event_store, "insert_observations", side_effect=RuntimeError
        ):
            with self.assertRaises(RuntimeError):
                self.ingest()

        self.assertEqual(self.events(), [])
        self.assertEqual(self.ingest(), (1, 1, 0))

    def test_unreadable_file_is_reported_and_retried(self):

        self.write("auth_2026-11-04_12-00-00.log", [failed(1)])

        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError):
            self.assertEqual(self.ingest(), (0, 0, 1))

        self.assertEqual(self.ingest(), (1, 1, 0))

    def test_yearless_december_line_collected_in_january(self):

        line = "Dec 31 23:00:00 soc sshd[1]: Failed password for a from 198.51.100.7 port 1 ssh2"
        sudo = "Dec 31 23:00:01 soc sudo: a : TTY=x ; USER=root ; COMMAND=/bin/id"

        self.write("auth_2027-01-02_12-00-00.log", [line, sudo])
        self.ingest()

        expected = datetime(2026, 12, 31, 23).astimezone(timezone.utc)

        self.assertEqual(self.events()[0].timestamp, expected)

        with closing(open_database(self.config)) as conn:
            stamp = conn.execute("SELECT timestamp FROM observations").fetchone()[0]

        self.assertTrue(stamp.startswith(("2026-12-31", "2027-01-01")))

    def test_privileged_logon_fragments_are_not_counted(self):

        whole = win(5, event_id=4672)

        self.write("windows_2026-11-04_12-00-00.log", [whole[:200], whole])
        self.ingest()

        self.assertEqual(
            self.observed(event_store.OBSERVED_PRIVILEGED_LOGON), 1
        )
        self.assertEqual(self.events(), [])


class DetectorTests(PipelineTestCase):

    def test_linux_counts(self):

        lines = [failed(n) for n in range(5)] + [SUDO]

        self.write("auth_2026-11-04_12-00-00.log", lines)
        self.write("auth_2026-11-04_13-00-00.log", lines)

        result = linux_detector.analyze(self.config)

        self.assertEqual(result.failed_logins, 5)
        self.assertEqual(result.sudo_commands, 1)
        self.assertEqual(result.files_read, 2)
        self.assertEqual(len(result.alerts), 2)

    def test_windows_failures_split_across_pulls_are_added_up(self):

        self.write("windows_2026-11-04_12-00-00.log", [win(1), win(2, minute=1)])
        self.write("windows_2026-11-04_13-00-00.log", [win(3, minute=2)])

        result = windows_detector.analyze(self.config)

        self.assertEqual(result.failed_by_account["bob"], 3)
        self.assertEqual(len(result.alerts), 1)

    def test_correlation_fires_once(self):

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(1), failed(2), failed(3), accepted(9)],
        )

        self.assertEqual(len(correlate.correlate(self.config).alerts), 1)

        again = correlate.correlate(self.config)

        self.assertEqual((again.alerts, again.suppressed), ([], 1))

    def test_no_data_at_all(self):

        self.assertEqual(linux_detector.analyze(self.config).alerts, [])
        self.assertEqual(windows_detector.analyze(self.config).alerts, [])
        self.assertEqual(correlate.correlate(self.config).alerts, [])


class WatermarkTests(PipelineTestCase):

    def collect(self, head, records):
        """Run the real collector against a stand-in endpoint."""

        scripts = []

        class Client:
            def __init__(self, **_):
                pass

            def execute_ps(self, script):
                scripts.append(script)
                output = str(head) if len(scripts) == 1 else "\x1e".join(records)
                return output, types.SimpleNamespace(error=[]), False

        module = types.ModuleType("pypsrp.client")
        module.Client = Client

        fakes = {"pypsrp": types.ModuleType("pypsrp"), "pypsrp.client": module}

        with mock.patch.dict(sys.modules, fakes):
            path = windows_collector.collect(self.config)

        return path, scripts[-1]

    def watermark(self):

        with closing(open_database(self.config)) as conn:
            return state.get_watermark(conn, state.COLLECTOR_WINDOWS, HOST)

    def test_bootstrap_then_incremental(self):

        path, script = self.collect(7, [win(6), win(7)])

        self.assertIsNotNone(path)
        self.assertNotIn("EventRecordID >", script)
        self.assertEqual(self.watermark(), 7)

        path, script = self.collect(7, [])

        self.assertIsNone(path)
        self.assertIn("EventRecordID > 7", script)
        self.assertEqual(self.watermark(), 7)

    def test_v12_watermark_file_is_carried_over(self):

        self.config.windows_watermark_state.write_text(json.dumps({HOST: 500}))

        _, script = self.collect(501, [win(501)])

        self.assertIn("EventRecordID > 500", script)
        self.assertEqual(self.watermark(), 501)

        # The old file is no longer consulted once the database knows.
        _, script = self.collect(501, [])

        self.assertIn("EventRecordID > 501", script)

    def test_cleared_log_moves_the_watermark_back(self):

        self.collect(900, [win(900)])

        _, script = self.collect(3, [win(3)])

        self.assertNotIn("EventRecordID >", script)
        self.assertEqual(self.watermark(), 3)

    def test_damaged_v12_file_means_bootstrap(self):

        self.config.windows_watermark_state.write_text("{oops")

        _, script = self.collect(1, [win(1)])

        self.assertNotIn("EventRecordID >", script)


if __name__ == "__main__":
    unittest.main()
