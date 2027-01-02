"""Tests for the read-only web dashboard (Stage 9)."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from unittest import mock

from test_cli import CommandTestCase
from test_ingest import PipelineTestCase, failed, win

from homesoc import cases
from homesoc.common.config import DEFAULTS, Config, _deep_merge
from homesoc.db import connect, open_database, transaction
from homesoc.db import incidents as incident_store
from homesoc.report import incidents
from homesoc.web import create_app

# A distinct source per platform, so the two attacks never group together.
LINUX_IP = "203.0.113.9"
WINDOWS_IP = "198.51.100.7"   # the address baked into win()


class WebTestCase(PipelineTestCase):

    def setUp(self):
        super().setUp()
        self.client = create_app(self.config).test_client()

    def build(self):
        """A Linux brute force (INC-00001) and a Windows one (INC-00002)."""

        self.write(
            "auth_2026-11-04_12-00-00.log",
            [failed(second, ip=LINUX_IP) for second in range(10, 16)],
        )
        self.write(
            "windows_2026-11-05_09-00-00.log", [win(record) for record in range(1, 7)]
        )
        self.detect()
        return incidents.generate(self.config)

    def page(self, path):
        response = self.client.get(path)
        return response.status_code, response.get_data(as_text=True)


class QueueTests(WebTestCase):

    def test_shows_every_incident_by_default(self):

        self.build()
        code, body = self.page("/")

        self.assertEqual(code, 200)
        self.assertIn("INC-00001", body)
        self.assertIn("INC-00002", body)
        self.assertIn(LINUX_IP, body)

    def test_platform_filter(self):

        self.build()
        _, body = self.page("/?platform=windows")

        self.assertIn("INC-00002", body)
        self.assertNotIn("INC-00001", body)
        self.assertNotIn(LINUX_IP, body)

    def test_minimum_risk_can_empty_the_queue(self):

        self.build()
        _, body = self.page("/?min_risk=100")

        self.assertIn("No incidents match", body)

    def test_a_time_window_on_one_platform(self):
        """The Stage 9 'done when' query, as a single request."""

        self.build()

        # The Windows attack is at 2026-11-04 11:00.
        _, inside = self.page(
            "/?platform=windows&since=2026-11-04T10:30&until=2026-11-04T11:30"
        )
        self.assertIn("INC-00002", inside)

        _, outside = self.page(
            "/?platform=windows&since=2026-11-04T12:00&until=2026-11-04T13:00"
        )
        self.assertIn("No incidents match", outside)

    def test_closed_false_positive_is_found_only_when_asked_for(self):

        self.build()

        with closing(open_database(self.config)) as conn:
            cases.close(conn, "2", "false_positive", "mistyped", "me", self.config.context)

        _, closed = self.page("/?status=closed")
        self.assertIn("INC-00002", closed)
        self.assertIn("false positive", closed)

        _, default = self.page("/")
        self.assertNotIn("INC-00002", default)

    def test_a_hostile_sort_value_is_ignored(self):

        self.build()
        code, _ = self.page("/?sort=;DROP TABLE alerts&dir=' OR 1")

        self.assertEqual(code, 200)

        with closing(open_database(self.config)) as conn:
            self.assertTrue(
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE name = 'alerts'"
                ).fetchone()
            )


class IncidentPageTests(WebTestCase):

    def test_detail(self):

        self.build()
        code, body = self.page("/incident/1")

        self.assertEqual(code, 200)
        self.assertIn("INC-00001", body)
        self.assertIn("linux-brute-force-source", body)
        self.assertIn("opened", body)          # the history
        self.assertIn("ssh_login", body)       # the event timeline

    def test_missing_incident(self):

        self.build()
        code, body = self.page("/incident/999")

        self.assertEqual(code, 404)
        self.assertIn("No such incident", body)

    def test_log_content_is_escaped(self):

        self.build()

        with closing(open_database(self.config)) as conn, transaction(conn):
            conn.execute(
                "UPDATE alerts SET message = ?, user_name = ? "
                "WHERE id = (SELECT MIN(id) FROM alerts)",
                ("<script>pwn()</script>", "<b>evil</b>"),
            )

        code, body = self.page("/incident/1")

        self.assertEqual(code, 200)
        self.assertIn("&lt;script&gt;pwn()&lt;/script&gt;", body)
        self.assertNotIn("<script>pwn()</script>", body)


class MetricsPageTests(WebTestCase):

    def test_metrics_page(self):

        self.build()
        code, body = self.page("/metrics")

        self.assertEqual(code, 200)
        self.assertIn('id="chart-data"', body)
        self.assertIn("linux-brute-force-source", body)   # rule efficacy table
        self.assertIn("Mean time to detect", body)

    def test_sources_page(self):

        self.build()
        code, body = self.page("/sources")

        self.assertEqual(code, 200)
        # The Linux brute force is attributed to a source address; the
        # Windows failed-logon alerts group by host/account and carry none,
        # so only the Linux source is listed here.
        self.assertIn(LINUX_IP, body)

    def test_nav_links_to_the_pages(self):

        self.build()
        _, body = self.page("/")

        self.assertIn('href="/metrics"', body)
        self.assertIn('href="/sources"', body)

    def test_chartjs_is_served_locally(self):

        code, body = self.page("/static/chart.umd.min.js")

        self.assertEqual(code, 200)
        self.assertIn("Chart.js", body)


class SafetyTests(WebTestCase):

    def test_the_connection_cannot_write(self):

        self.build()

        conn = connect(self.config.database_path, create=False, read_only=True)

        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("UPDATE incidents SET status = 'closed'")

        finally:
            conn.close()

    def test_no_database_yet(self):

        home = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, home, ignore_errors=True)

        config = Config(_deep_merge(DEFAULTS, {"paths": {"home": home}}))
        client = create_app(config).test_client()

        response = client.get("/")

        self.assertEqual(response.status_code, 503)
        self.assertIn("No data yet", response.get_data(as_text=True))


class GracefulErrorTests(WebTestCase):

    def test_a_database_error_shows_try_again_not_500(self):

        self.build()

        with mock.patch.object(
            incident_store, "search", side_effect=sqlite3.OperationalError("locked")
        ):
            code, body = self.page("/")

        self.assertEqual(code, 503)
        self.assertIn("Try again", body)

    def test_an_unexpected_error_is_a_page_not_a_blank_500(self):

        self.build()

        with mock.patch.object(
            incident_store, "search", side_effect=ValueError("boom")
        ):
            code, body = self.page("/")

        self.assertEqual(code, 500)
        self.assertIn("Something went wrong", body)
        self.assertNotIn("boom", body)   # the detail stays in the logs


class WebCommandTests(CommandTestCase):

    def test_the_command_starts_the_server(self):

        from unittest import mock

        with mock.patch("flask.app.Flask.run") as run:
            self.homesoc("web", "--port", "9999")

        self.assertTrue(run.called)
        self.assertEqual(run.call_args.kwargs.get("port"), 9999)


if __name__ == "__main__":
    unittest.main()
