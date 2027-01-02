"""Tests for the coverage report and the demo corpus (Stage 10)."""

from __future__ import annotations

import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

from test_ingest import PipelineTestCase

from homesoc.enrich import attack
from homesoc.report import coverage as cov
from homesoc.report import incidents
from homesoc.rules import loader

RULES = loader.load_files(loader.rule_files(loader.BUILTIN_DIR))
COVERED = attack.coverage(RULES)
DEMO_CORPUS = Path(__file__).resolve().parent.parent / "demo" / "corpus"


class ReportTests(unittest.TestCase):

    def rows(self, outcomes):
        return cov.rows(COVERED, outcomes, RULES)

    def test_a_passing_scenario_marks_its_technique(self):

        outcomes = [
            cov.ScenarioOutcome("spray", frozenset({"linux-password-spray"}), True)
        ]
        by_technique = {row.technique: row for row in self.rows(outcomes)}

        self.assertEqual(by_technique["T1110.003"].result, "pass")
        self.assertIn("spray", by_technique["T1110.003"].scenarios)
        # A technique no scenario touches is marked as such.
        self.assertEqual(by_technique["T1133"].result, "no scenario")

    def test_a_failing_scenario_is_flagged(self):

        outcomes = [
            cov.ScenarioOutcome("rdp", frozenset({"windows-rdp-public-source"}), False)
        ]
        by_technique = {row.technique: row for row in self.rows(outcomes)}

        self.assertTrue(by_technique["T1133"].result.startswith("FAIL"))

    def test_markdown_has_every_technique(self):

        markdown = cov.as_markdown(self.rows([]), "2027-01-02")

        self.assertIn("# Detection coverage", markdown)
        for item in COVERED:
            self.assertIn(item.technique, markdown)


class ReportCommandTests(unittest.TestCase):

    def setUp(self):
        from homesoc.common.log import reset_logging
        self.addCleanup(reset_logging)
        reset_logging()

    def test_report_covers_every_technique_from_the_scenarios(self):

        from homesoc.cli import main

        scenarios = Path(__file__).resolve().parent / "scenarios"
        out = Path(tempfile.mkdtemp()) / "coverage.md"
        self.addCleanup(shutil.rmtree, out.parent, ignore_errors=True)

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            code = main(
                ["coverage", "--report", str(out), "--scenarios", str(scenarios)]
            )

        self.assertEqual(code, 0, buffer.getvalue())

        report = out.read_text()
        self.assertIn(f"{len(COVERED)} of {len(COVERED)} technique(s)", report)


class DemoCorpusTests(PipelineTestCase):

    def test_the_demo_corpus_makes_a_populated_dashboard(self):

        self.assertTrue(DEMO_CORPUS.exists(), "demo corpus missing")

        for log in DEMO_CORPUS.glob("*.log"):
            shutil.copy2(log, self.config.log_dir / log.name)

        self.detect()
        result = incidents.generate(self.config)

        # Several incidents, across more than one severity.
        self.assertGreaterEqual(result.total, 5)

        from contextlib import closing

        from homesoc.db import incidents as incident_store
        from homesoc.db import open_database

        with closing(open_database(self.config)) as conn:
            severities = {
                row["severity"] for row in incident_store.search(
                    conn, statuses=("open", "investigating", "closed"), limit=100
                )
            }

        self.assertIn("CRITICAL", severities)
        self.assertIn("HIGH", severities)
        self.assertIn("MEDIUM", severities)


if __name__ == "__main__":
    unittest.main()
