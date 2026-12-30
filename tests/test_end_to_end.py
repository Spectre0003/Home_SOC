"""
The whole pipeline over the log samples, compared with a stored result.

If a change to the rules or parsers is meant to alter the result, look at
the difference, then write the new one with:

    python tests/test_end_to_end.py --update
"""

from __future__ import annotations

import json
import sys
import unittest
from contextlib import closing

from test_ingest import PipelineTestCase
from test_parsers import FIXTURES, sample

from homesoc.db import open_database
from homesoc.report import dashboard, incidents
from homesoc.respond import actions

EXPECTED = FIXTURES / "expected.json"

QUERY = """
SELECT a.rule_id, a.severity, a.entity_key, a.event_count,
       a.window_start, a.last_event_at, a.message, i.id AS incident, i.status,
       (SELECT group_concat(what, ', ') FROM (
           SELECT r.action_type || ' ' || r.target AS what
           FROM response_actions r WHERE r.incident_id = i.id ORDER BY r.id
       )) AS response
FROM incidents i
JOIN incident_alerts ia ON ia.incident_id = i.id
JOIN alerts a ON a.id = ia.alert_id
ORDER BY a.window_start, a.rule_id
"""


class EndToEndTests(PipelineTestCase):

    def run_pipeline(self, *names):

        for name in names:

            kind = "auth" if name.startswith("linux") else "windows"

            (self.config.log_dir / f"{kind}_2026-11-06_00-00-00.log").write_text(
                sample(name), encoding="utf-8"
            )

        self.detect()
        incidents.generate(self.config)
        actions.respond(self.config)
        dashboard.generate(self.config)

        with closing(open_database(self.config)) as conn:
            return [dict(row) for row in conn.execute(QUERY)]

    def attack_result(self):
        return self.run_pipeline("linux_attacks.log", "windows_attacks.log")

    def test_attacks(self):

        self.maxDiff = None

        self.assertEqual(
            self.attack_result(), json.loads(EXPECTED.read_text(encoding="utf-8"))
        )

    def test_ordinary_day_raises_nothing(self):

        self.assertEqual(self.run_pipeline("linux_normal.log"), [])

    def test_hostile_names_raise_no_success_or_other_source(self):

        found = self.run_pipeline("linux_hostile.log")

        self.assertNotIn("CRITICAL", {row["severity"] for row in found})
        self.assertNotIn("203.0.113.9", {row["entity_key"] for row in found})


if __name__ == "__main__":

    if "--update" in sys.argv:

        case = EndToEndTests()
        case.setUp()
        EXPECTED.write_text(
            json.dumps(case.attack_result(), indent=2) + "\n", encoding="utf-8"
        )
        case.doCleanups()

    else:
        unittest.main()
