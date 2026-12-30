"""Each built-in rule added in v1.4 fires when it should, and only then."""

from __future__ import annotations

import unittest
from datetime import timedelta

from homesoc.common.patterns import scope_of
from homesoc.detect import engine
from homesoc.parse.event import Event
from homesoc.rules import loader
from test_alerts import T0, event
from test_rules import RuleTestCase


HOUR = 3600

RULES = {
    rule.rule_id: rule
    for rule in loader.load_files(loader.rule_files(loader.BUILTIN_DIR))
}


def windows(seconds, outcome="failure", user="bob", ip=None, logon_type=3):

    return Event.create(
        timestamp=T0 + timedelta(seconds=seconds),
        platform="windows",
        category="authentication",
        action="windows_logon",
        outcome=outcome,
        raw=f"{seconds} {outcome} {user} {ip}",
        user=user,
        source_ip=ip,
        host="WIN",
        logon_type=logon_type,
    )


def fired(events):
    """IDs of all built-in rules that raise an alert over *events*."""

    return {
        rule_id for rule_id, rule in RULES.items() if engine.evaluate(rule, events)
    }


class SprayTests(unittest.TestCase):

    def test_linux(self):

        users = [event(n, user=f"u{n}") for n in range(5)]

        self.assertIn("linux-password-spray", fired(users))
        self.assertNotIn("linux-password-spray", fired(users[:4]))

        one = [event(n, user="admin") for n in range(50)]
        self.assertNotIn("linux-password-spray", fired(one))

    def test_windows_spray_is_missed_by_the_account_rule(self):

        users = [windows(n, user=f"u{n}", ip="198.51.100.7") for n in range(5)]

        found = fired(users)

        self.assertIn("windows-password-spray", found)
        self.assertNotIn("windows-failed-logons-account", found)


class SlowBruteForceTests(unittest.TestCase):

    def test_only_the_slow_rule_sees_a_slow_attack(self):

        slow = [event(n * 2 * HOUR) for n in range(10)]

        self.assertEqual(fired(slow), {"linux-slow-brute-force"})
        self.assertEqual(fired(slow[:9]), set())

    def test_fast_attack_is_left_to_the_other_rules(self):

        self.assertNotIn(
            "linux-slow-brute-force", fired([event(n) for n in range(100)])
        )

    def test_days_apart_is_not_one_attack(self):

        self.assertEqual(fired([event(n * 25 * HOUR) for n in range(20)]), set())

    def test_windows_without_addresses(self):

        slow = [windows(n * 2 * HOUR) for n in range(10)]

        self.assertEqual(fired(slow), {"windows-slow-brute-force"})


class PublicRdpTests(unittest.TestCase):

    def rdp(self, ip, **changes):

        values = {"outcome": "success", "logon_type": 10, "ip": ip, **changes}

        return fired([windows(1, **values)])

    def test_fires_only_for_public_rdp_success(self):

        rule = {"windows-rdp-public-source"}

        self.assertEqual(self.rdp("8.8.8.8"), rule)
        self.assertEqual(self.rdp("::ffff:8.8.8.8"), rule)
        self.assertEqual(self.rdp("192.168.8.128"), set())
        self.assertEqual(self.rdp(None), set())
        self.assertEqual(self.rdp("8.8.8.8", logon_type=3), set())
        self.assertEqual(self.rdp("8.8.8.8", outcome="failure"), set())

    def test_scope(self):

        for address in ("10.0.0.1", "127.0.0.1", "169.254.1.1", "::1", "fe80::1"):
            self.assertEqual(scope_of(address), "private", address)

        self.assertEqual(scope_of("2606:4700::1111"), "public")
        self.assertIsNone(scope_of("somehost"))


class FormatTests(RuleTestCase):

    def test_new_settings_are_checked(self):

        self.assertProblem("threshold of at least 2", threshold=1, lasting="1h")
        self.assertProblem("30s, 5m", lasting="long")
        self.assertProblem("never occurs", match={"source.scope": "external"})


if __name__ == "__main__":
    unittest.main()
