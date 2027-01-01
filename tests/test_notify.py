"""Tests for notifications (Stage 8)."""

from __future__ import annotations

import json
import threading
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from test_alerts import at
from test_cli import CommandTestCase
from test_ingest import PipelineTestCase, accepted, failed

from homesoc import cases, notify
from homesoc.db import open_database
from homesoc.notify import discord
from homesoc.report import incidents

URL = "https://discord.com/api/webhooks/123456/abc-DEF_token"


class NotifyTestCase(PipelineTestCase):

    def setUp(self):

        super().setUp()

        self.config._data["notify"]["discord"]["webhook_url"] = URL
        self.sent = []

        patch = mock.patch.object(
            discord, "post", side_effect=lambda url, message: self.sent.append(message)
        )
        self.post = patch.start()
        self.addCleanup(patch.stop)

    def attack(self, *lines, hour=12):

        self.write(f"auth_2026-11-04_{hour}-00-00.log", lines or at(10, 5))
        self.detect()
        incidents.generate(self.config)

        return notify.send_pending(self.config)


class WhenToNotifyTests(NotifyTestCase):

    def test_once_per_incident_however_much_it_grows(self):

        self.assertEqual(self.attack(), ["INC-00001"])
        self.assertEqual(self.attack(), [])
        self.assertEqual(self.attack(*at(10, 20), hour=13), [])

        self.assertEqual(len(self.sent), 1)
        self.assertTrue(self.sent[0]["embeds"][0]["title"].startswith("New: "))

    def test_again_when_it_becomes_more_severe(self):

        self.attack()

        self.assertEqual(self.attack(*at(10, 5), accepted(30), hour=13), ["INC-00001"])
        self.assertIn("More severe: ", self.sent[1]["embeds"][0]["title"])
        self.assertEqual(self.attack(), [])

    def test_again_when_the_attack_goes_on_after_closing(self):

        self.attack()

        with closing(open_database(self.config)) as conn:
            cases.close(conn, "1", "test", "mine", "me", self.config.context)

        self.assertEqual(self.attack(), [])
        self.assertEqual(self.attack(*at(10, 9), hour=13), ["INC-00001"])
        self.assertIn("Reopened: ", self.sent[1]["embeds"][0]["title"])
        self.assertEqual(self.attack(), [])

    def test_not_when_a_person_reopens_it(self):

        self.attack()

        with closing(open_database(self.config)) as conn:
            cases.close(conn, "1", "test", "mine", "me", self.config.context)
            cases.reopen(conn, "1", "not sure", "me", self.config.context)

        self.assertEqual(notify.send_pending(self.config), [])

    def test_minimum_risk(self):

        self.config._data["notify"]["min_risk"] = 100
        self.assertEqual(self.attack(), [])

        self.config._data["notify"]["min_risk"] = 60
        self.assertEqual(notify.send_pending(self.config), ["INC-00001"])

    def test_failure_is_tried_again(self):

        self.post.side_effect = discord.NotifyError("down")

        with self.assertRaises(discord.NotifyError):
            self.attack()

        self.post.side_effect = None
        self.assertEqual(notify.send_pending(self.config), ["INC-00001"])
        self.assertEqual(notify.send_pending(self.config), [])


class MessageTests(NotifyTestCase):

    def test_many_incidents_make_one_message_within_the_limits(self):

        lines = [
            failed(second, ip=f"198.51.100.{number}", user="x" * 32)
            for number in range(1, 31)
            for second in range(10, 16)
        ]

        self.assertEqual(len(self.attack(*lines)), 30)

        (message,) = self.sent

        self.assertEqual(len(message["embeds"]), discord.MAX_SHOWN)
        self.assertIn("30 incidents", message["content"])
        self.assertIn("and 5 more", message["content"])
        self.assertLessEqual(len(message["content"]), 2000)

    def test_longest_possible_message_is_accepted_by_discord(self):

        self.attack()

        with closing(open_database(self.config)) as conn:
            conn.execute(
                "UPDATE alerts SET title = ?, message = ?", ("t" * 999, "m" * 9999)
            )
            found = [
                notify.notifications.Pending(row, "worse", 1)
                for row in notify.incident_store.active(conn) * 9
            ]
            message = discord.build(conn, found, [], self.config.context)

        total = sum(
            len(e["title"]) + len(e["description"]) + len(e["footer"]["text"])
            for e in message["embeds"]
        )

        self.assertLessEqual(total, 6000)

    def test_attacker_cannot_format_or_mention(self):

        self.attack(
            *at(10, 5), accepted(30, user="`@everyone`https://example.com/**x**")
        )

        (message,) = self.sent
        self.assertEqual(message["allowed_mentions"], {"parse": []})

        for line in message["embeds"][0]["description"].splitlines():

            outside = "".join(line.split("`")[::2])

            self.assertNotIn("everyone", outside)
            self.assertNotIn("example.com", outside)

    def test_code(self):

        self.assertEqual(discord.code("a`b\n c\u202ed"), "`a'b c d`")
        self.assertEqual(discord.code("\u200b"), "`?`")
        self.assertEqual(len(discord.code("x" * 999)), discord.MAX_TEXT + 2)


class Answer(BaseHTTPRequestHandler):

    def do_POST(self):

        body = self.rfile.read(int(self.headers["Content-Length"]))

        self.server.requests.append((self.path, dict(self.headers), json.loads(body)))
        self.send_response(self.server.status)
        self.send_header("Location", "/elsewhere")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST

    def log_message(self, *args):
        pass


class SendingTests(unittest.TestCase):

    def setUp(self):

        self.server = HTTPServer(("127.0.0.1", 0), Answer)
        self.server.requests = []
        self.addCleanup(self.server.server_close)

        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

        patch = mock.patch.dict("os.environ", {"no_proxy": "127.0.0.1"})
        patch.start()
        self.addCleanup(patch.stop)

        self.url = f"http://127.0.0.1:{self.server.server_port}/secret-token"

    def test_request(self):

        self.server.status = 200
        discord.post(self.url, {"content": "héllo"})

        ((path, headers, body),) = self.server.requests

        self.assertEqual(path, "/secret-token?wait=true")
        self.assertTrue(headers["User-Agent"].startswith("DiscordBot (https://"))
        self.assertEqual(body, {"content": "héllo"})

    def test_errors_are_explained_without_the_address(self):

        for status, expected in (
            (404, "deleted"), (429, "limiting"), (500, "HTTP 500"), (302, "HTTP 302"),
        ):
            with self.subTest(status):

                self.server.status = status
                self.server.requests.clear()

                with self.assertRaisesRegex(discord.NotifyError, expected) as caught:
                    discord.post(self.url, {})

                self.assertNotIn("secret", str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertEqual(len(self.server.requests), 1)   # no redirect

    def test_no_connection(self):

        with self.assertRaisesRegex(discord.NotifyError, "Could not reach"):
            discord.post("http://127.0.0.1:1/secret-token", {})

    def test_address(self):

        for good in (
            URL, f" {URL}\n", URL.replace("discord", "ptb.discord"),
            URL.replace("discord.com", "discordapp.com"), URL.replace("api", "api/v10"),
        ):
            self.assertEqual(discord.check_url(good), good.strip())

        for bad in (
            None, "", "PASTE-YOUR-WEBHOOK-URL-HERE", URL.replace("https", "http"),
            URL.replace("discord.com", "discord.com.example.com"),
            URL.replace("discord.com", "discord.com@example.com"), URL + "/../x",
        ):
            with self.subTest(bad), self.assertRaises(discord.NotifyError):
                discord.check_url(bad)


class NotifyCommandTests(CommandTestCase):

    def use(self, url):
        self.configure(notify={"discord": {"webhook_url": url}})
        self.path.chmod(0o600)

    def test_off(self):

        self.assertIn("Notifications are off", self.homesoc("run"))
        self.assertIn("no webhook", self.homesoc("notify", "--test", code=1))
        self.assertIn('"embeds"', self.homesoc("notify", "--dry-run"))

    def test_placeholder_does_not_stop_detection(self):

        self.use("PASTE-YOUR-WEBHOOK-URL-HERE")

        output = self.homesoc("run", code=1)

        self.assertIn("not one from Discord", output)
        self.assertIn("Total incidents", output)
        self.assertNotIn("PASTE", output)
        self.assertIn("not one from Discord", self.homesoc("config", "--check", code=1))

    def test_on(self):

        self.use(URL)

        with mock.patch.object(discord, "post") as post:
            self.assertIn("Test message sent", self.homesoc("notify", "--test"))
            self.assertIn("Notified about: INC-", self.homesoc("run"))
            self.assertIn("Nothing to notify", self.homesoc("notify"))
            self.assertIn("Nothing to send", self.homesoc("notify", "--dry-run"))

        self.assertEqual(post.call_count, 2)

    def test_check_warns_if_others_can_read_the_secret(self):

        self.use(URL)
        self.assertNotIn(URL, self.homesoc("config", "--check"))

        self.path.chmod(0o644)

        output = self.homesoc("config", "--check", code=1)

        self.assertIn("chmod 600", output)
        self.assertNotIn(URL, output)

    def test_environment_comes_first(self):

        self.use("wrong")

        with mock.patch.dict("os.environ", {"HOMESOC_DISCORD_WEBHOOK": URL}):
            self.homesoc("config", "--check")

    def test_invalid_settings(self):

        for value in (101, -1, "high", True):
            self.configure(notify={"min_risk": value})
            self.assertIn("from 0 to 100", self.homesoc("config", code=2))

        self.configure(notify={"discord": {"webhook_url": 5}})
        self.assertIn("text or null", self.homesoc("config", code=2))


if __name__ == "__main__":
    unittest.main()
