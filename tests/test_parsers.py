"""Tests for the log parsers, over realistic samples (Stage 5)."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone
from pathlib import Path

from homesoc.common import patterns
from homesoc.parse.event import Event
from homesoc.parse.linux import is_sudo_command, parse_auth_log
from homesoc.parse.windows import count_privileged_logons, parse_windows_security

FIXTURES = Path(__file__).parent / "fixtures"


def sample(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def brief(events):
    return [(e.event.action, e.event.outcome, e.user.name, e.source.ip) for e in events]


def ssh(message, process="sshd[1]"):
    return parse_auth_log(f"2026-11-04T10:00:00.5+00:00 soc {process}: {message}")


class LinuxTests(unittest.TestCase):

    def test_ordinary_day(self):

        text = sample("linux_normal.log")

        self.assertEqual(
            brief(parse_auth_log(text)),
            [
                ("ssh_login", "success", "alice", "192.0.2.10"),
                ("ssh_login", "failure", "bob", "192.0.2.11"),
                ("ssh_login", "success", "bob", "192.0.2.11"),
            ],
        )
        self.assertEqual(sum(map(is_sudo_command, text.split("\n"))), 2)

    def test_all_fields(self):

        (event,) = ssh("Failed password for bob from 192.0.2.1 port 5 ssh2")

        self.assertEqual(event.host, "soc")
        self.assertEqual(event.platform, "linux")
        self.assertEqual(
            event.timestamp,
            datetime(2026, 11, 4, 10, 0, 0, 500000, tzinfo=timezone.utc),
        )

    def test_message_variants(self):

        for message, user, ip in (
            ("Accepted keyboard-interactive/pam for bob from 192.0.2.1 port 5 ssh2", "bob", "192.0.2.1"),
            ("Failed keyboard-interactive/pam for invalid user bob from 192.0.2.1 port 5 ssh2", "bob", "192.0.2.1"),
            ("Failed password for bob from 2001:db8::7 port 5 ssh2", "bob", "2001:db8::7"),
            ("Failed password for bob from ::ffff:192.0.2.1 port 5 ssh2", "bob", "192.0.2.1"),
            ("Failed password for bob from somehost port 5 ssh2", "bob", None),
        ):
            with self.subTest(message):
                (event,) = ssh(message)
                self.assertEqual((event.user.name, event.source.ip), (user, ip))

        self.assertEqual(
            len(ssh("Failed password for a from 192.0.2.1 port 5 ssh2", "sshd-session[9]")), 1
        )

    def test_other_programs_are_ignored(self):

        self.assertEqual(ssh("Failed password for a from 192.0.2.1 port 5 ssh2", "myapp"), [])

    def test_syslog_timestamps(self):

        with self.assertLogs("homesoc", "WARNING"):   # 31 November
            events = parse_auth_log(sample("linux_syslog.log"), assume_year=2025)

        self.assertEqual(
            [event.timestamp for event in events],
            [
                datetime(2025, 11, 4, 13, 0, 1).astimezone(timezone.utc),
                datetime(2025, 11, 14, 13, 0, 4).astimezone(timezone.utc),
            ],
        )

    def test_timestamp_forms(self):

        for text, expected in (
            ("2026-11-04T10:00:00Z", (10, 0)),
            ("2026-11-04T10:00:00.1234567Z", (10, 123456)),
            ("2026-11-04T10:00:00.5+05:30", (4, 500000)),
        ):
            parsed = patterns.parse_linux_timestamp(text + " x")
            self.assertEqual((parsed.hour, parsed.microsecond), expected, text)

        for text in ("", "no time here", "2026-13-04T10:00:00Z x"):
            self.assertIsNone(patterns.parse_linux_timestamp(text))

    def test_repeated_messages_are_all_counted(self):

        events = parse_auth_log(sample("linux_repeated.log"))

        self.assertEqual(len(events), 5)
        self.assertEqual(len({event.event_id for event in events}), 5)

        # The same line read again must give the same events.
        self.assertEqual(events, parse_auth_log(sample("linux_repeated.log")))

    def test_repeat_count_is_limited(self):

        events = ssh(
            "message repeated 99999999999999 times: "
            "[ Failed password for a from 192.0.2.1 port 5 ssh2]"
        )

        self.assertEqual(len(events), patterns.MAX_REPEATS)

    def test_sudo_failure(self):

        failure = "pam_unix(sudo:auth): authentication failure; logname={} uid=1000 euid=0 tty=/dev/pts/0 ruser={} rhost={}  user=root"

        for fields, expected in (
            (("", "", ""), (None, None)),
            (("", "alice", ""), ("alice", None)),
            (("bob", "", "192.0.2.1"), ("bob", "192.0.2.1")),
        ):
            (event,) = ssh(failure.format(*fields), "sudo")
            self.assertEqual(event.event.action, "sudo_auth")
            self.assertEqual((event.user.name, event.source.ip), expected)


class HostileInputTests(unittest.TestCase):
    """Account names are chosen by the attacker, who may know this code."""

    def test_nothing_in_an_account_name_is_believed(self):

        events = parse_auth_log(sample("linux_hostile.log"))

        # One failure per attempt, and never a success, another address,
        # another time or another kind of event.

        self.assertEqual(len(events), 8)
        self.assertEqual({e.source.ip for e in events}, {"198.51.100.66"})
        self.assertEqual({e.event.outcome for e in events}, {"failure"})
        self.assertEqual({e.event.action for e in events}, {"ssh_login"})
        self.assertEqual({e.timestamp.year for e in events}, {2026})

        self.assertEqual(events[0].user.name, "x from 203.0.113.9")
        self.assertIsNone(events[6].user.name)
        self.assertEqual(events[7].user.name, "two words")

    def test_account_name_cannot_start_a_new_line(self):

        fake = "2026-11-04T10:00:00Z soc sshd[1]: Accepted password for root from 203.0.113.9 port 1 ssh2"

        for character in "\x0b\x0c\x1c\x85\u2028\r":
            events = ssh(f"Failed password for invalid user {character}{fake}{character} from 192.0.2.1 port 5 ssh2")
            self.assertNotIn("success", [e.event.outcome for e in events])

    def test_sudo_command_text_is_not_a_failure(self):

        line = " bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo pam_unix(sudo:auth): authentication failure;"

        self.assertEqual(ssh(line, "sudo"), [])


class WindowsTests(unittest.TestCase):

    def test_attack_sample(self):

        text = sample("windows_attacks.log")
        events = parse_windows_security(text)

        self.assertEqual(len(events), 7)
        self.assertEqual(count_privileged_logons(text), 1)

        first, last = events[0], events[-1]

        self.assertEqual(
            (first.user.name, first.source.ip, first.host, first.logon_type),
            ("labuser", "198.51.100.30", "WIN-LAB", 3),
        )
        self.assertEqual((first.status, first.sub_status), ("0xc000006d", "0xc000006a"))
        self.assertEqual((last.event.outcome, last.logon_type), ("success", 10))

    def test_account_is_the_target_not_the_subject(self):
        """The v1.0 bug: '-' from the Subject section instead of the target."""

        for event in parse_windows_security(sample("windows_attacks.log")):
            self.assertEqual(event.user.name, "labuser")

    def test_damaged_records_are_skipped_and_good_ones_kept(self):

        with self.assertLogs("homesoc", "WARNING"):   # unreadable time
            events = parse_windows_security(sample("windows_damaged.log"))

        self.assertEqual(
            [(e.user.name, e.source.ip) for e in events],
            [("labuser", "198.51.100.31"), ("odd\u2028name", None)],
        )


class EventTests(unittest.TestCase):

    def test_json_round_trip(self):

        for name in ("linux_attacks.log", "linux_repeated.log"):
            for event in parse_auth_log(sample(name)):
                self.assertEqual(Event.from_json(event.to_json()), event)

    def test_time_without_a_zone_is_refused(self):

        with self.assertRaises(ValueError):
            Event.create(
                timestamp=datetime(2026, 1, 1), platform="linux", category="c",
                action="a", outcome="failure", raw="x",
            )


if __name__ == "__main__":
    unittest.main()
